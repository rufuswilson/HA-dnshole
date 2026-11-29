"""Standalone, bounded UDP DNS load generator for ESP32."""
import ipaddress
import re

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import sensor, socket, switch, text_sensor
from esphome.const import CONF_ID

DEPENDENCIES = ['esp32', 'network']
AUTO_LOAD = ['sensor', 'switch', 'text_sensor']
MULTI_CONF = False

ns = cg.esphome_ns.namespace('dnshole_stress')
Stress = ns.class_('Stress', cg.Component)
RunSwitch = ns.class_('RunSwitch', switch.Switch)


def address(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError as err:
        raise cv.Invalid('target must be a literal IPv4 address') from err
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved:
        raise cv.Invalid('target must be a unicast IPv4 address')
    return int(ip)


def domain(value):
    value = cv.string_strict(value).rstrip('.').lower()
    if len(value) > 230 or not value or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in value.split('.')):
        raise cv.Invalid('domain must contain valid ASCII DNS labels and be at most 230 characters')
    return value


COUNTERS = ('attempted', 'sent', 'send_errors', 'window_full', 'responses',
            'timeouts', 'cancelled', 'unmatched', 'nxdomain', 'servfail', 'other_rcode', 'truncated')


def check_config(config):
    if config['rate'] * config['duration'] > 60000:
        raise cv.Invalid('rate times duration must not exceed 60000 queries')
    socket.consume_sockets(1, 'dnshole_stress', socket.SocketType.UDP)(config)
    return config


CONFIG_SCHEMA = cv.All(cv.Schema({
    cv.GenerateID(): cv.declare_id(Stress),
    cv.Required('target'): address,
    cv.Optional('port', default=53): cv.port,
    cv.Required('domain'): domain,
    cv.Optional('unique_names', default=False): cv.boolean,
    cv.Optional('query_type', default='A'): cv.one_of('A', 'AAAA', upper=True),
    cv.Optional('rate', default=10): cv.int_range(min=1, max=200),
    cv.Optional('duration', default=30): cv.int_range(min=1, max=3600),
    cv.Optional('timeout', default=5000): cv.int_range(min=100, max=30000),
    cv.Optional('max_in_flight', default=32): cv.int_range(min=1, max=128),
    cv.Required('run'): switch.switch_schema(RunSwitch),
    cv.Optional('status'): text_sensor.text_sensor_schema(),
    **{cv.Optional(key): sensor.sensor_schema(accuracy_decimals=0) for key in COUNTERS},
    cv.Optional('latency_mean'): sensor.sensor_schema(unit_of_measurement='ms', accuracy_decimals=1),
    cv.Optional('latency_max'): sensor.sensor_schema(unit_of_measurement='ms', accuracy_decimals=1),
}).extend(cv.COMPONENT_SCHEMA), cv.only_on_esp32, check_config)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    for key in ('target', 'port', 'domain', 'unique_names', 'rate', 'duration', 'timeout', 'max_in_flight'):
        cg.add(getattr(var, 'set_' + key)(config[key]))
    cg.add(var.set_query_type(28 if config['query_type'] == 'AAAA' else 1))
    control = await switch.new_switch(config['run'])
    cg.add(control.set_parent(var))
    cg.add(var.set_run_switch(control))
    if 'status' in config:
        cg.add(var.set_status_sensor(await text_sensor.new_text_sensor(config['status'])))
    for key in COUNTERS + ('latency_mean', 'latency_max'):
        if key in config:
            cg.add(getattr(var, 'set_' + key + '_sensor')(await sensor.new_sensor(config[key])))
