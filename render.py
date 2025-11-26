#!/usr/bin/env python3

import json
import argparse
import os
from jinja2 import Environment, FileSystemLoader

parser = argparse.ArgumentParser()
parser.add_argument("json_file")
parser.add_argument("--template", default="zeek.j2")

args = parser.parse_args()

try:
    with open(args.json_file, 'r') as f:
        data = json.load(f)
except FileNotFoundError:
    print(f"Error: Could not find file '{args.json_file}'")
    exit(1)
except json.JSONDecodeError:
    print(f"Error: '{args.json_file}' is not valid JSON.")
    exit(1)

def map_snmp_type(snmp_type):
    mapping = {
        'OBJID':   'string',
        'OCTETSTR':     'string',
        'INTEGER':     'int',
        'INTEGER32':     'int',
        'INTEGER64':     'int',
        'NETADDR':   'subnet',
        'IPADDR': 'addr',
        'COUNTER':  'count',
        'COUNTER64':  'count',
        'GAUGE': 'count',
        'TIMETICKS': 'count'
    }
    if snmp_type not in mapping:
        raise ValueError(f"Unknown SNMP type encountered: {snmp_type}")

    return mapping.get(snmp_type, snmp_type)

def enum_map_snmp_type(snmp_type):
    mapping = {
        'OBJID':   'SNMP::Table::OID',
        'OCTETSTR':     'SNMP::Table::OCTETS',
        'INTEGER':     'SNMP::Table::SIGNED',
        'INTEGER32':     'SNMP::Table::SIGNED',
        'INTEGER64':     'SNMP::Table::SIGNED',
        'NETADDR':   'subnet',
        'IPADDR': 'SNMP::Table::ADDRESS',
        'COUNTER':  'SNMP::Table::UNSIGNED',
        'COUNTER64':  'SNMP::Table::UNSIGNED',
        'GAUGE': 'SNMP::Table::UNSIGNED',
        'TIMETICKS': 'SNMP::Table::UNSIGNED'
    }
    if snmp_type not in mapping:
        raise ValueError(f"Unknown SNMP type encountered: {snmp_type}")

    return mapping.get(snmp_type, snmp_type)

def entry_to_table(value):
    if not value or not isinstance(value, str):
        return value
    if value.endswith("Entry"):
        value = value[:-5]
    value = value + "Table"
    return value[0].upper() + value[1:]

env = Environment(loader=FileSystemLoader(os.getcwd()))

env.filters['map_type'] = map_snmp_type
env.filters['enum_map_type'] = enum_map_snmp_type
env.filters['entry_to_table'] = entry_to_table

try:
    template = env.get_template(args.template)
except Exception as e:
    print(f"Error loading template '{args.template}': {e}")
    exit(1)

print(template.render(data))
