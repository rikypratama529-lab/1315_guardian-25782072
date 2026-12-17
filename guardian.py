
#!/usr/bin/env python3


import csv

import os

import re

import time

import subprocess

from datetime import datetime

from concurrent.futures import ThreadPoolExecutor, as_completed


import yaml

from netmiko import ConnectHandler



# ==========================================================

# CONFIGURATION

# ==========================================================


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


INVENTORY_FILE = os.path.join(BASE_DIR, "inventory.yaml")

POLICY_FILE = os.path.join(BASE_DIR, "desired_state.yaml")


# Bisa diganti untuk pengujian Task 5:

# python3 -c "import guardian; guardian.PLAYBOOK='x.yaml'; guardian.main()"

PLAYBOOK = os.path.join(BASE_DIR, "deploy_golden.yaml")


ANSIBLE_TIMEOUT = 60



# ==========================================================

# YAML

# ==========================================================


def load_yaml(filename):

    with open(filename, "r") as file:

        return yaml.safe_load(file)



def get_devices(inventory):

    devices = []

    groups = inventory.get("all", {}).get("children", {})


    for group_name in ("routers", "switches"):

        hosts = groups.get(group_name, {}).get("hosts", {})


        for name, data in hosts.items():

            devices.append({

                "name": name,

                "ip": data["ansible_host"],

                "role": "router" if group_name == "routers" else "switch",

            })


    return devices



# ==========================================================

# NETMIKO CONNECTION

# ==========================================================


def make_connection(device, inventory):

    vars_data = inventory["all"]["children"]["network_devices"]["vars"]


    return ConnectHandler(

        device_type="cisco_ios",

        host=device["ip"],

        username=vars_data["ansible_user"],

        password=vars_data["ansible_password"],

        fast_cli=False,

    )



# ==========================================================

# GS-01: HOSTNAME

# ==========================================================


def check_hostname(connection, device, xyz):

    expected = f"{device['name']}-{xyz}"

    actual = connection.find_prompt().strip().rstrip("#>").strip()


    status = "COMPLIANT" if actual == expected else "DRIFT"


    return {

        "code": "GS-01",

        "item": "hostname",

        "expected": expected,

        "actual": actual,

        "status": status,

    }



# ==========================================================

# GS-02: SYSLOG

# ==========================================================


def check_syslog(connection, syslog_server):

    output = connection.send_command(

        "show running-config | include logging host"

    )


    expected = f"logging host {syslog_server}"

    found = expected in output.splitlines()


    return {

        "code": "GS-02",

        "item": "syslog",

        "expected": expected,

        "actual": output.strip() if output.strip() else "missing",

        "status": "COMPLIANT" if found else "DRIFT",

    }



# ==========================================================

# GS-03: ROUTER LOOPBACK

# ==========================================================


def check_loopback(connection, policy):

    loop = policy["router_policy"]["loopback"]


    output = connection.send_command(

        f"show running-config interface {loop['name']}"

    )


    brief = connection.send_command(

        f"show ip interface brief | include {loop['name']}"

    )


    expected_ip = loop["ip"].split("/")[0]

    expected_description = loop["description"]


    has_ip = expected_ip in output

    has_description = expected_description in output

    is_up = bool(re.search(r"\bup\s+up\b", brief))


    checks_ok = has_ip and has_description and is_up


    actual_parts = []


    if not is_up:

        actual_parts.append("interface not up/up")


    if not has_ip:

        actual_parts.append("IP missing or incorrect")


    if not has_description:

        actual_parts.append("description missing or incorrect")


    actual = (

        "correct and up/up"

        if checks_ok

        else ", ".join(actual_parts)

    )


    return {

        "code": "GS-03",

        "item": loop["name"],

        "expected": (

            f"{expected_ip}/32, {expected_description}, up/up"

        ),

        "actual": actual,

        "status": "COMPLIANT" if checks_ok else "DRIFT",

    }



# ==========================================================

# GS-04: SWITCH VLAN

# ==========================================================


def check_vlan(connection, policy):

    vlan = policy["switch_policy"]["vlan"]


    output = connection.send_command(

        f"show vlan id {vlan['id']}"

    )


    expected = f"VLAN {vlan['id']} name {vlan['name']}"


    exists = (

        str(vlan["id"]) in output

        and vlan["name"] in output

        and "not found" not in output.lower()

    )


    actual = (

        expected

        if exists

        else f"VLAN {vlan['id']} missing or name incorrect"

    )


    return {

        "code": "GS-04",

        "item": f"VLAN {vlan['id']}",

        "expected": expected,

        "actual": actual,

        "status": "COMPLIANT" if exists else "DRIFT",

    }



# ==========================================================

# POLL ONE DEVICE

# ==========================================================


def poll_device(device, policy, inventory):

    results = []

    connection = None


    try:

        connection = make_connection(device, inventory)


        results.append(

            check_hostname(connection, device, policy["npm_xyz"])

        )


        results.append(

            check_syslog(connection, policy["syslog_server"])

        )


        if device["role"] == "router":

            results.append(check_loopback(connection, policy))

        else:

            results.append(check_vlan(connection, policy))


    except Exception as error:

        results.append({

            "code": "CONNECTION",

            "item": "SSH connection",

            "expected": "reachable",

            "actual": f"UNREACHABLE: {str(error)}",

            "status": "UNREACHABLE",

        })


    finally:

        if connection:

            try:

                connection.disconnect()

            except Exception:

                pass


    return device["name"], results



# ==========================================================

# POLL ALL DEVICES IN PARALLEL

# ==========================================================


def poll_all(devices, policy, inventory):

    all_results = {}


    with ThreadPoolExecutor(max_workers=7) as executor:

        futures = {

            executor.submit(

                poll_device, device, policy, inventory

            ): device

            for device in devices

        }


        for future in as_completed(futures):

            device_name, results = future.result()

            all_results[device_name] = results


    return all_results



# ==========================================================

# ANSIBLE HEAL

# ==========================================================


def run_ansible(hosts):

    if not hosts:

        return {

            "exit_code": None,

            "output": "No reachable drifted devices.",

            "recap": "No PLAY RECAP",

        }


    limit_hosts = ",".join(hosts)


    command = [

        "ansible-playbook",

        "-i", INVENTORY_FILE,

        PLAYBOOK,

        "--limit", limit_hosts,

    ]


    print("\n[AUTO-HEAL] Running Ansible...")

    print("[AUTO-HEAL] Target:", limit_hosts)

    print("[AUTO-HEAL] Playbook:", PLAYBOOK)


    try:

        result = subprocess.run(

            command,

            capture_output=True,

            text=True,

            timeout=ANSIBLE_TIMEOUT,

        )


        output = (result.stdout or "") + "\n" + (result.stderr or "")


        recap_lines = [

            line for line in output.splitlines()

            if "PLAY RECAP" in line or

            re.search(r"\bok=\d+.*changed=\d+", line)

        ]


        recap = "\n".join(recap_lines)


        print(output)


        print("[AUTO-HEAL] Exit code:", result.returncode)


        return {

            "exit_code": result.returncode,

            "output": output,

            "recap": recap if recap else "PLAY RECAP not found",

        }


    except subprocess.TimeoutExpired:

        message = (

            f"Ansible timed out after {ANSIBLE_TIMEOUT} seconds."

        )


        print("[AUTO-HEAL]", message)


        return {

            "exit_code": 124,

            "output": message,

            "recap": "PLAY RECAP unavailable (timeout)",

        }


    except Exception as error:

        message = str(error)


        print("[AUTO-HEAL] ERROR:", message)


        return {

            "exit_code": 1,

            "output": message,

            "recap": "PLAY RECAP unavailable",

        }



# ==========================================================

# CSV REPORT

# ==========================================================


def write_csv(filename, cycle, results, actions):

    file_exists = (

        os.path.exists(filename)

        and os.path.getsize(filename) > 0

    )


    with open(filename, "a", newline="") as file:

        writer = csv.writer(file)


        if not file_exists:

            writer.writerow([

                "timestamp",

                "cycle",

                "device",

                "code",

                "item",

                "expected",

                "actual",

                "status",

                "action",

            ])


        timestamp = datetime.now().strftime(

            "%Y-%m-%d %H:%M:%S"

        )


        for device_name, checks in results.items():

            for check in checks:

                writer.writerow([

                    timestamp,

                    cycle,

                    device_name,

                    check["code"],

                    check["item"],

                    check["expected"],

                    check["actual"],

                    check["status"],

                    actions.get(device_name, "NONE"),

                ])



# ==========================================================

# INCIDENT REPORT

# ==========================================================


def write_incident_report(filename, message):

    timestamp = datetime.now().strftime(

        "%Y-%m-%d %H:%M:%S"

    )


    with open(filename, "a") as file:

        file.write(f"\n## {timestamp}\n\n")

        file.write(message)

        file.write("\n\n")



# ==========================================================

# DISPLAY CHECK RESULTS

# ==========================================================


def display_results(results):

    for device_name in sorted(results):

        for check in results[device_name]:

            status = check["status"]


            if status == "COMPLIANT":

                label = "[OK]"

            elif status == "DRIFT":

                label = "[DRIFT]"

            else:

                label = "[UNREACHABLE]"


            print(

                f"{label} {device_name} - "

                f"{check['code']} {check['item']}: "

                f"{check['actual']}"

            )



# ==========================================================

# MAIN GUARDIAN: WATCH + HEAL + VERIFY + REPORT

# ==========================================================


def main():

    inventory = load_yaml(INVENTORY_FILE)

    policy = load_yaml(POLICY_FILE)


    devices = get_devices(inventory)


    interval = policy["guardian"]["poll_interval"]

    max_attempts = policy["guardian"]["max_heal_attempts"]

    xyz = policy["npm_xyz"]


    csv_file = os.path.join(

        BASE_DIR, f"monitoring_log_{xyz}.csv"

    )


    report_file = os.path.join(

        BASE_DIR, f"incident_report_{xyz}.md"

    )


    print(

        f"\n[GUARDIAN - {xyz}] monitoring "

        f"{', '.join(d['name'] for d in devices)} "

        f"every {interval}s"

    )


    cycle = 0


    # Incident state

    incident_open = False

    incident_start = None

    incident_attempts = 0

    incident_hosts = set()

    escalation_reported = False


    try:

        while True:

            cycle_start = time.time()

            cycle += 1


            print("\n" + "=" * 55)

            print(f"GUARDIAN CYCLE {cycle}")

            print("=" * 55)


            # WATCH

            poll_start = time.time()


            results = poll_all(

                devices, policy, inventory

            )


            polling_time = time.time() - poll_start


            display_results(results)


            print(

                f"\nPolling {len(devices)} devices "

                f"completed in {polling_time:.2f} seconds"

            )


            # Identify DRIFT and UNREACHABLE devices

            drift_hosts = []

            unreachable_hosts = []


            for device_name, checks in results.items():

                statuses = [c["status"] for c in checks]


                if "UNREACHABLE" in statuses:

                    unreachable_hosts.append(device_name)


                elif "DRIFT" in statuses:

                    drift_hosts.append(device_name)


            actions = {

                device["name"]: "NONE"

                for device in devices

            }


            # OPEN INCIDENT

            if drift_hosts and not incident_open:

                incident_open = True

                incident_start = datetime.now()

                incident_attempts = 0

                incident_hosts = set()

                escalation_reported = False


                print("\n[INCIDENT] New incident opened.")


                write_incident_report(

                    report_file,

                    (

                        f"Incident opened at {incident_start}.\n"

                        f"Initial drift devices: {', '.join(drift_hosts)}."

                    ),

                )


            # HEAL DRIFTED REACHABLE DEVICES

            if incident_open and drift_hosts:

                incident_hosts.update(drift_hosts)


                if incident_attempts < max_attempts:

                    incident_attempts += 1


                    print(

                        f"\n[AUTO-HEAL] Attempt "

                        f"{incident_attempts}/{max_attempts}"

                    )


                    for host in drift_hosts:

                        actions[host] = "TRIGGER_ANSIBLE"


                    heal_result = run_ansible(drift_hosts)


                    write_incident_report(

                        report_file,

                        (

                            f"Attempt {incident_attempts}/{max_attempts}\n"

                            f"Target devices: {', '.join(drift_hosts)}\n"

                            f"Exit code: {heal_result['exit_code']}\n\n"

                            f"PLAY RECAP:\n"

                            f"{heal_result['recap']}\n\n"

                            f"Output:\n{heal_result['output']}"

                        ),

                    )


                else:

                    if not escalation_reported:

                        print(

                            "\n[ESCALATE] Still drifting after "

                            f"{max_attempts} remediation attempts."

                        )


                        for host in drift_hosts:

                            actions[host] = "ESCALATE_HUMAN"


                        write_incident_report(

                            report_file,

                            (

                                "ESCALATION\n"

                                f"Still drifting after {max_attempts} "

                                "remediation attempts.\n"

                                f"Devices: {', '.join(drift_hosts)}.\n"

                                "Human intervention is required."

                            ),

                        )


                        escalation_reported = True


            # KEEP INCIDENT OPEN IF DEVICE IS UNREACHABLE

            if incident_open and unreachable_hosts:

                print(

                    "\n[INCIDENT] Waiting for unreachable devices: "

                    + ", ".join(unreachable_hosts)

                )


                write_incident_report(

                    report_file,

                    (

                        "Incident remains open.\n"

                        "UNREACHABLE devices: "

                        + ", ".join(unreachable_hosts)

                    ),

                )


            # VERIFY RECOVERY

            all_compliant = all(

                check["status"] == "COMPLIANT"

                for checks in results.values()

                for check in checks

            )


            if incident_open and all_compliant:

                recovered_at = datetime.now()

                recovery_time = (

                    recovered_at - incident_start

                ).total_seconds()


                print(

                    "\n[RECOVERED] Incident closed, "

                    f"time to recover {recovery_time:.2f}s"

                )


                for host in incident_hosts:

                    actions[host] = "VERIFIED_RECOVERED"


                write_incident_report(

                    report_file,

                    (

                        "Incident recovered and closed.\n"

                        f"Affected devices: {', '.join(sorted(incident_hosts))}\n"

                        f"Time to recover: {recovery_time:.2f} seconds."

                    ),

                )


                incident_open = False

                incident_start = None

                incident_attempts = 0

                incident_hosts = set()

                escalation_reported = False


            # CSV

            write_csv(

                csv_file,

                cycle,

                results,

                actions,

            )


            # CYCLE SUMMARY

            print("\nCycle summary:")


            if all_compliant:

                print("[OK] All checks COMPLIANT.")

            else:

                print(

                    f"[SUMMARY] DRIFT: {len(drift_hosts)}, "

                    f"UNREACHABLE: {len(unreachable_hosts)}"

                )


            # WAIT UNTIL NEXT CYCLE

            elapsed = time.time() - cycle_start

            sleep_time = max(0, interval - elapsed)


            print(

                f"\nNext cycle in {sleep_time:.2f} seconds..."

            )


            time.sleep(sleep_time)


    except KeyboardInterrupt:

        print("\n[GUARDIAN] Monitoring stopped by user.")



if __name__ == "__main__":

    main()

