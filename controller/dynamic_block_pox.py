from pox.core import core
import pox.openflow.libopenflow_01 as of

log = core.getLogger()

# Track packets from each source IP
packet_count = {}
BLOCK_THRESHOLD = 10
BLOCKED_IP = "10.0.0.3"   # h3

# MAC learning table
mac_to_port = {}


def block_host(connection, src_ip):
    """
    Install a flow rule to drop packets from suspicious host
    """
    msg = of.ofp_flow_mod()
    msg.match.dl_type = 0x0800   # IPv4
    msg.match.nw_src = src_ip
    msg.priority = 100
    connection.send(msg)
    log.warning("BLOCKED suspicious host: %s", src_ip)


def _handle_PacketIn(event):
    packet = event.parsed
    if not packet.parsed:
        return

    connection = event.connection
    dpid = connection.dpid
    in_port = event.port

    # Initialize MAC table for this switch
    if dpid not in mac_to_port:
        mac_to_port[dpid] = {}

    # Learn source MAC address
    mac_to_port[dpid][packet.src] = in_port  

    # Check if packet is IPv4
    ip_packet = packet.find('ipv4')
    if ip_packet:
        src_ip = str(ip_packet.srcip)
        dst_ip = str(ip_packet.dstip)

        if src_ip not in packet_count:
            packet_count[src_ip] = 0
        packet_count[src_ip] += 1

        log.info("Packet from %s to %s | Count = %d", src_ip, dst_ip, packet_count[src_ip])

        # Block suspicious host after threshold
        if src_ip == BLOCKED_IP and packet_count[src_ip] > BLOCK_THRESHOLD:
            block_host(connection, src_ip)
            return

    # NORMAL LEARNING SWITCH FORWARDING
    msg = of.ofp_packet_out()
    msg.data = event.ofp

    if packet.dst in mac_to_port[dpid]:
        out_port = mac_to_port[dpid][packet.dst]
    else:
        out_port = of.OFPP_FLOOD

    msg.actions.append(of.ofp_action_output(port=out_port))
    connection.send(msg)


def _handle_ConnectionUp(event):
    log.info("Switch connected: %s", event.connection)


def launch():
    core.openflow.addListenerByName("ConnectionUp", _handle_ConnectionUp)
    core.openflow.addListenerByName("PacketIn", _handle_PacketIn)
    log.info("Dynamic Host Blocking POX Controller Started")
