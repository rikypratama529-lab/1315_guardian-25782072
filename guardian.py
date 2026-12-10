
#!/usr/bin/env python3


import csv

import os

import re

import time

from datetime import datetime

from concurrent.futures import ThreadPoolExecutor, as_completed


import yaml

from netmiko import ConnectHandler



BASE_DIR = os.path.dirname(os.path.abspath(__file__))


INVENTORY_FILE = os.path.join(BASE_DIR, "inventory.yaml")

POLICY_FILE = os.path.join(BASE_DIR, "desired_state.yaml")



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



def make_connection(device, inventory):

    vars_data = inventory["all"]["children"]["network_devices"]["vars"]


    return ConnectHandler(

        device_type="cisco_ios",

        host=device["ip"],

        username=vars_data["ansible_user"],

        password=vars_data["ansible_password"],

        fast_cli=False,

    )



def check_hostname(connection, device, xyz):

    expected = f"{device['name']}-{xyz}"

    actual = connection.find_prompt().strip().rstrip("#>").strip()


    status = "COMPLIANT" if actual == expected else "DRIFT"


    if status == "DRIFT":

        actual = f"renamed to {actual}"


    return {

        "code": "GS-01",

        "item": "hostname",

        "expected": expected,

        "actual": actual,

        "status": status,

    }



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

        actual_parts.append("shutdown or not up/up")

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

            connection.disconnect()


    return device["name"], results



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



def write_csv(filename, cycle, results):

    file_exists = os.path.exists(filename)


    with open(filename, "a", newline="") as file:

        writer = csv.writer(file)


        if not file_exists or os.path.getsize(filename) == 0:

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

                    "NONE",

                ])



def main():

    inventory = load_yaml(INVENTORY_FILE)

    policy = load_yaml(POLICY_FILE)


    devices = get_devices(inventory)


    interval = policy["guardian"]["poll_interval"]

    xyz = policy["npm_xyz"]


    csv_file = os.path.join(

        BASE_DIR, f"monitoring_log_{xyz}.csv"

    )


    print(

        f"[GUARDIAN - {xyz}] monitoring "

        f"{', '.join(d['name'] for d in devices)} "

        f"every {interval}s"

    )


    cycle = 0


    try:

        while True:

            cycle += 1

            start = time.time()


            print(

                f"\n[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "

                f"=== cycle {cycle} ==="

            )


            results = poll_all(devices, policy, inventory)


            for device_name in sorted(results):

                for check in results[device_name]:

                    if check["status"] == "COMPLIANT":

                        symbol = "OK"

                    elif check["status"] == "DRIFT":

                        symbol = "DRIFT"

                    else:

                        symbol = "UNREACHABLE"


                    print(

                        f"[{symbol}] {device_name} "

                        f"{check['code']} {check['item']}: "

                        f"{check['actual']}"

                    )


            elapsed = time.time() - start


            print(

                f"\npolled {len(devices)} devices "

                f"in {elapsed:.2f}s"

            )


            write_csv(csv_file, cycle, results)


            sleep_time = max(0, interval - elapsed)

            time.sleep(sleep_time)


    except KeyboardInterrupt:

        print("\n[GUARDIAN] Monitoring stopped by user.")



if __name__ == "__main__":

    main()

