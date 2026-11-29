import ipaddress
import re

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import binary_sensor, esp32, sensor, socket, switch, text_sensor
from esphome.const import CONF_ID
from esphome.core import CORE

CODEOWNERS = []
DEPENDENCIES = ['esp32', 'network']
MULTI_CONF = False
AUTO_LOAD = ['binary_sensor', 'sensor', 'switch', 'text_sensor']

ns = cg.esphome_ns.namespace('DNShole')
DNShole = ns.class_('DNShole', cg.Component)
FilteringSwitch = ns.class_('FilteringSwitch', switch.Switch)


def upstream(value):
    try:
        address = ipaddress.IPv4Address(value)
    except (ValueError, ipaddress.AddressValueError) as err:
        raise cv.Invalid('upstream must be a literal IPv4 address') from err
    if address.is_unspecified or address.is_multicast or address.is_loopback or address.is_reserved:
        raise cv.Invalid('upstream must be a unicast IPv4 address')
    return int(address)


def validate_endpoints(config):
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,31}', CORE.name):
        raise cv.Invalid('esphome name must start with a lowercase letter or digit for reporting')
    return config


def register_socket_requirements(config):
    udp = config['concurrency']['udp']
    tcp = config['concurrency']['tcp']
    # UDP listener, upstream slots, and refresh listener.
    socket.consume_sockets(udp + 2, 'dnshole', socket.SocketType.UDP)(config)
    # Active/queued clients, worker upstreams, transient accept, reporting,
    # and one concurrent updater connection.
    socket.consume_sockets(3 * tcp + 3, 'dnshole', socket.SocketType.TCP)(config)
    socket.consume_sockets(1, 'dnshole', socket.SocketType.TCP_LISTEN)(config)
    return config


def public_key(value):
    value = cv.string_strict(value)
    if not re.fullmatch(r'04[0-9a-f]{128}', value):
        raise cv.Invalid('publisher_public_key must be a lowercase uncompressed P-256 public key')
    return value


def entity_schema(schema):
    def normalize(value):
        return {'name': value} if isinstance(value, str) else value

    return cv.All(normalize, schema)


def entity_fields():
    return {
        cv.Optional('status_dns'): entity_schema(binary_sensor.binary_sensor_schema()),
        cv.Optional('status_filtering'): entity_schema(binary_sensor.binary_sensor_schema()),
        cv.Optional('queries_received'): entity_schema(sensor.sensor_schema(accuracy_decimals=0, state_class='total_increasing', unit_of_measurement='queries')),
        cv.Optional('queries_blocked'): entity_schema(sensor.sensor_schema(accuracy_decimals=0, state_class='total_increasing', unit_of_measurement='queries')),
        cv.Optional('filtering'): entity_schema(switch.switch_schema(FilteringSwitch)),
        cv.Optional('list_installed'): entity_schema(text_sensor.text_sensor_schema()),
    }


CONFIG_SCHEMA = cv.All(
    cv.Schema({
        cv.GenerateID(): cv.declare_id(DNShole),
        cv.Optional('upstream', default=['1.1.1.1']): cv.All(cv.ensure_list(upstream), cv.Length(min=1, max=4)),
        cv.Required('host'): upstream,
        cv.Optional('publisher_public_key'): public_key,
        cv.Optional('ports', default={}): cv.Schema({
            cv.Optional('dns', default=53): cv.port,
            cv.Optional('update', default=8080): cv.port,
            cv.Optional('reporting', default=8080): cv.port,
            cv.Optional('refresh', default=5354): cv.int_range(min=1024, max=65535),
        }),
        cv.Optional('concurrency', default={}): cv.Schema({
            cv.Optional('udp', default=4): cv.int_range(min=1, max=16),
            cv.Optional('tcp', default=2): cv.int_range(min=1, max=8),
        }),
        cv.Optional('entities'): cv.Schema(entity_fields()),
    }).extend(cv.COMPONENT_SCHEMA),
    validate_endpoints,
    cv.only_on_esp32,
    register_socket_requirements,
)


async def to_code(config):
    # Modern ESPHome excludes these IDF components unless an integration requests them.
    # lwIP also limits TCP and UDP control blocks independently of descriptors.
    # All socket consumers have registered during validation at this point.
    counts = socket.get_socket_counts()
    esp32.set_idf_sdkconfig_default('CONFIG_LWIP_MAX_ACTIVE_TCP', max(16, counts.tcp))
    esp32.set_idf_sdkconfig_default('CONFIG_LWIP_MAX_UDP_PCBS', max(16, counts.udp))
    esp32.request_http_client()
    esp32.include_builtin_idf_component('json')
    cg.add_define('DNSHOLE_UDP_SLOTS', config['concurrency']['udp'])
    cg.add_define('DNSHOLE_TCP_WORKERS', config['concurrency']['tcp'])
    var = cg.new_Pvariable(config[CONF_ID])
    if 'publisher_public_key' in config:
        cg.add_define('USE_DNSHOLE_SIGNATURE_VERIFICATION')
        cg.add(var.set_publisher_public_key(config['publisher_public_key']))
    await cg.register_component(var, config)
    entities = config.get('entities', {})
    if 'list_installed' in entities:
        cg.add(var.set_list_installed_sensor(await text_sensor.new_text_sensor(entities['list_installed'])))
    for address in config['upstream']:
        cg.add(var.add_upstream(address))
    ports = config['ports']
    cg.add(var.set_port(ports['dns']))
    for key, setter in (('status_dns', var.set_dns_status), ('status_filtering', var.set_filtering_status)):
        if key in entities:
            cg.add(setter(await binary_sensor.new_binary_sensor(entities[key])))
    for key, setter in (('queries_received', var.set_queries_sensor), ('queries_blocked', var.set_blocked_sensor)):
        if key in entities:
            cg.add(setter(await sensor.new_sensor(entities[key])))
    switch_config = entities.get('filtering')
    if switch_config is not None:
        control = await switch.new_switch(switch_config)
        cg.add(control.set_parent(var))
        cg.add(var.set_filtering_switch(control))
    host = config['host']
    cg.add(var.set_update_url(f"http://{ipaddress.IPv4Address(host)}:{ports['update']}/manifest.json"))
    cg.add(var.set_reporting(host, ports['reporting']))
    cg.add(var.set_report_listen_port(ports['refresh']))
