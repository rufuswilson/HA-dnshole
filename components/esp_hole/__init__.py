import ipaddress
import re

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import binary_sensor, esp32, sensor, switch
from esphome.const import CONF_ID
from .fixture import encode_seed

CODEOWNERS = []
DEPENDENCIES = ['esp32', 'network']
MULTI_CONF = False
AUTO_LOAD = ['binary_sensor', 'sensor', 'switch']

ns = cg.esphome_ns.namespace('esp_hole')
EspHole = ns.class_('EspHole', cg.Component)
FilteringSwitch = ns.class_('FilteringSwitch', switch.Switch)


def upstream(value):
    try:
        address = ipaddress.IPv4Address(value)
    except (ValueError, ipaddress.AddressValueError) as err:
        raise cv.Invalid('upstream must be a literal IPv4 address') from err
    if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_reserved:
        raise cv.Invalid('upstream must be a unicast IPv4 address')
    return int(address)


def validate_test_domains(value):
    try:
        encode_seed(value)
    except ValueError as err:
        raise cv.Invalid(str(err)) from err
    return value


def update_url(value):
    value = cv.url(value)
    if not value.startswith('http://') or len(value) >= 256:
        raise cv.Invalid('update_url must be an HTTP URL shorter than 256 characters')
    return value


def node_name(value):
    value = cv.string_strict(value)
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}', value):
        raise cv.Invalid('node must be 1–32 lowercase letters, digits, hyphens or underscores')
    return value


CONFIG_SCHEMA = cv.All(
    cv.Schema({
        cv.GenerateID(): cv.declare_id(EspHole),
        cv.Required('upstream'): cv.All(cv.ensure_list(upstream), cv.Length(min=1, max=4)),
        cv.Optional('port', default=53): cv.port,
        cv.Optional('update_url'): update_url,
        cv.Optional('test_domains'): cv.All(cv.ensure_list(cv.string_strict), validate_test_domains),
        cv.Optional('status_dns'): binary_sensor.binary_sensor_schema(),
        cv.Optional('status_filtering'): binary_sensor.binary_sensor_schema(),
        cv.Optional('queries_received'): sensor.sensor_schema(accuracy_decimals=0, state_class='total_increasing', unit_of_measurement='queries'),
        cv.Optional('queries_blocked'): sensor.sensor_schema(accuracy_decimals=0, state_class='total_increasing', unit_of_measurement='queries'),
        cv.Optional('filtering'): switch.switch_schema(FilteringSwitch),
        cv.Optional('reporting'): cv.Schema({
            cv.Required('host'): upstream,
            cv.Required('node'): node_name,
            cv.Optional('port', default=8080): cv.port,
            cv.Optional('refresh_port', default=5354): cv.int_range(min=1024, max=65535),
        }),
        cv.GenerateID('seed_id'): cv.declare_id(cg.uint8),
    }).extend(cv.COMPONENT_SCHEMA),
    cv.only_on_esp32,
)


async def to_code(config):
    # The updater is compiled even when update_url is omitted. Modern ESPHome
    # excludes these built-in IDF components unless an integration requests them.
    if hasattr(esp32, 'request_http_client'):
        esp32.request_http_client()
    elif hasattr(esp32, 'include_builtin_idf_component'):
        esp32.include_builtin_idf_component('esp_http_client')
    if hasattr(esp32, 'include_builtin_idf_component'):
        esp32.include_builtin_idf_component('json')
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    for address in config['upstream']:
        cg.add(var.add_upstream(address))
    cg.add(var.set_port(config['port']))
    for key, setter in (('status_dns', var.set_dns_status), ('status_filtering', var.set_filtering_status)):
        if key in config:
            cg.add(setter(await binary_sensor.new_binary_sensor(config[key])))
    for key, setter in (('queries_received', var.set_queries_sensor), ('queries_blocked', var.set_blocked_sensor)):
        if key in config:
            cg.add(setter(await sensor.new_sensor(config[key])))
    switch_config = config.get('filtering')
    if switch_config is not None:
        control = await switch.new_switch(switch_config)
        cg.add(control.set_parent(var))
        cg.add(var.set_filtering_switch(control))
    if 'update_url' in config:
        cg.add(var.set_update_url(config['update_url']))
    if 'reporting' in config:
        report = config['reporting']
        cg.add(var.set_reporting(report['host'], report['port'], report['node']))
        cg.add(var.set_report_listen_port(report['refresh_port']))
    if 'test_domains' in config:
        seed = encode_seed(config['test_domains'])
        data = cg.progmem_array(config['seed_id'], list(seed))
        cg.add(var.set_seed(data, len(seed)))
