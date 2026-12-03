# Lab topology

A small enterprise network built in Cisco Packet Tracer 9.0. Its configs (`show running-config`)
form the **clean baseline** in `lab/baseline/configs/`. Every seeded bug in `lab/bugs/` is a
deliberate change to this design, so the baseline must match this document exactly.

## 1. Diagram

```mermaid
flowchart TB
    INET(("Internet<br/>ISP Lo0 198.51.100.1"))
    ISP["ISP<br/>(router 2911)"]
    EDGE["EDGE<br/>(router 2911)<br/>NAT/PAT + OUTSIDE-IN ACL"]
    WEB["WEB server<br/>172.16.1.10<br/>public 203.0.113.5"]
    CORE["CORE<br/>(router 2911 + HWIC-2T)<br/>OSPF ABR"]
    DSW["HQ-DSW<br/>(L3 switch 3560-24PS)<br/>SVIs VLAN 10–50"]
    ASW["HQ-ASW<br/>(switch 2960)"]
    BR1["BR1<br/>(router 2911 + HWIC-2T)"]
    BR1SW["BR1-SW<br/>(switch 2960)"]
    BR2["BR2<br/>(router 2911 + HWIC-2T)"]
    BR2SW["BR2-SW<br/>(switch 2960)"]

    INET --- ISP
    ISP -- "203.0.113.0/29" --- EDGE
    EDGE -- "DMZ 172.16.1.0/24" --- WEB
    EDGE -- "10.0.0.0/30" --- CORE
    CORE -- "10.0.0.4/30" --- DSW
    DSW -- "trunk" --- ASW
    CORE -- "serial 10.0.1.0/30" --- BR1
    CORE -- "serial 10.0.2.0/30" --- BR2
    BR1 -- "trunk" --- BR1SW
    BR2 -- "trunk" --- BR2SW

    subgraph area0 ["OSPF area 0 (HQ backbone)"]
        EDGE
        CORE
        DSW
    end
    subgraph area1 ["OSPF area 1 (branches)"]
        BR1
        BR2
    end
```

CORE sits in both areas: its HQ links are in area 0 and its serial WAN links are in area 1,
which makes it the **Area Border Router (ABR)**.

## 2. Devices and links

| Device | PT model | Interface | Connects to | IP address |
|---|---|---|---|---|
| ISP | 2911 | G0/0 | EDGE G0/1 | 203.0.113.1/29 |
| | | Lo0 | "an internet host" | 198.51.100.1/32 |
| EDGE | 2911 | G0/0 | CORE G0/0 | 10.0.0.1/30 |
| | | G0/1 | ISP G0/0 (outside) | 203.0.113.2/29 |
| | | G0/2 | WEB server | 172.16.1.1/24 |
| | | Lo0 | management | 10.255.255.1/32 |
| CORE | 2911 + HWIC-2T | G0/0 | EDGE G0/0 | 10.0.0.2/30 |
| | | G0/1 | HQ-DSW G0/1 | 10.0.0.5/30 |
| | | S0/0/0 | BR1 S0/0/0 | 10.0.1.1/30 |
| | | S0/0/1 | BR2 S0/0/0 | 10.0.2.1/30 |
| | | Lo0 | management | 10.255.255.2/32 |
| HQ-DSW | 3560-24PS | G0/1 (`no switchport`) | CORE G0/1 | 10.0.0.6/30 |
| | | G0/2 | HQ-ASW G0/1 (trunk) | — |
| | | VLAN 10/20/30/40/50 SVIs | HQ VLANs | 10.10.X.1/24 |
| | | Lo0 | management | 10.255.255.3/32 |
| HQ-ASW | 2960-24TT | G0/1 | HQ-DSW G0/2 (trunk) | — |
| | | VLAN 10 SVI | management | 10.10.10.2/24 |
| BR1 | 2911 + HWIC-2T | S0/0/0 | CORE S0/0/0 | 10.0.1.2/30 |
| | | G0/0.30 / G0/0.40 | BR1-SW (trunk) | 10.20.30.1/24, 10.20.40.1/24 |
| | | Lo0 | management | 10.255.255.4/32 |
| BR1-SW | 2960-24TT | G0/1 | BR1 G0/0 (trunk) | VLAN 30 SVI 10.20.30.2/24 |
| BR2 | 2911 + HWIC-2T | S0/0/0 | CORE S0/0/1 | 10.0.2.2/30 |
| | | G0/0.30 / G0/0.40 | BR2-SW (trunk) | 10.30.30.1/24, 10.30.40.1/24 |
| | | Lo0 | management | 10.255.255.5/32 |
| BR2-SW | 2960-24TT | G0/1 | BR2 G0/0 (trunk) | VLAN 30 SVI 10.30.30.2/24 |

Branch routers use **router-on-a-stick**: one physical port, one sub-interface per VLAN
(`encapsulation dot1Q 30`). Put the DCE end of each serial cable on CORE and set `clock rate 64000` there.

## 3. Subnets (security zones)

| Zone | Subnet(s) | Gateway | Hosts |
|---|---|---|---|
| admin | 10.10.10.0/24 (VLAN 10) | 10.10.10.1 | Admin PC .10 |
| finance | 10.10.20.0/24 (VLAN 20) | 10.10.20.1 | Finance PC .10 |
| staff | 10.10.30.0/24, 10.20.30.0/24, 10.30.30.0/24 (VLAN 30) | .1 | Staff PC .10 at each site |
| guest | 10.10.40.0/24, 10.20.40.0/24, 10.30.40.0/24 (VLAN 40) | .1 | Guest PC .10 at each site |
| servers | 10.10.50.0/24 (VLAN 50) | 10.10.50.1 | File server .10, Finance DB .20, Syslog/NTP server .30 |
| dmz | 172.16.1.0/24 | 172.16.1.1 | Web server .10 (static NAT to 203.0.113.5) |
| internet | everything else | — | ISP Lo0 198.51.100.1 |
| (infrastructure) | 10.0.0.0/16 links, 10.255.255.0/24 loopbacks | — | routers/switches |

Use **static IPs** on all PCs and servers (no DHCP). It keeps the ACLs simple.
Native VLAN on every trunk is **999** (an unused VLAN), not VLAN 1.

## 4. Routing

- OSPF process 1, router-id = the device's Lo0 address.
- **Area 0**: EDGE G0/0, CORE G0/0 + G0/1, HQ-DSW G0/1, all HQ SVIs, EDGE G0/2 (DMZ), HQ loopbacks.
- **Area 1**: CORE S0/0/0 + S0/0/1, BR1/BR2 serial links, branch sub-interfaces and loopbacks.
- `passive-interface` on every interface that faces hosts (SVIs, sub-interfaces, DMZ, loopbacks),
  **never** on a router-to-router link.
- EDGE has `ip route 0.0.0.0 0.0.0.0 203.0.113.1` and `default-information originate` in OSPF,
  so every router learns the default route.
- ISP has **no** routes to 10.0.0.0/8. Like the real internet, it can only reach our public IPs.
- ISP has `ip route 203.0.113.4 255.255.255.252 203.0.113.2`. This routes our public NAT range
  (203.0.113.4–.7, which includes the web server's .5) to EDGE, the way a real ISP routes a customer's block.
  Without it, the ISP treats .5 as a host directly on the /29 link, and Batfish never sends the packet to
  EDGE (a real router would answer ARP for its NAT address, but Batfish doesn't model that).

## 5. Security policy (the intent `policy.yaml` will describe)

| Rule | Enforced by |
|---|---|
| Guest must not reach admin, finance, servers or staff (any site) | `GUEST-IN` inbound on every guest SVI / sub-interface |
| Staff must not reach finance | `STAFF-IN` inbound on every staff SVI / sub-interface |
| Finance → servers on 443 and 1433; staff → servers on 445 | allowed, since nothing blocks it |
| Internet may reach only the DMZ web server, on 80/443 | `OUTSIDE-IN` inbound on EDGE G0/1 + static NAT |
| Internet must not reach any internal zone | `OUTSIDE-IN` + ISP has no route to 10.0.0.0/8 |
| Only admin may manage devices, and only over SSH | `MGMT-ONLY` access-class on VTY lines, `transport input ssh` |

The ACLs are **filtered close to the source** (inbound on the user-facing gateway). The traffic is
dropped as soon as it enters the network, before it uses any links.

### ACLs

```
! HQ-DSW, applied: interface Vlan40 / ip access-group GUEST-IN in
! (BR1/BR2: same ACL on G0/0.40, with that site's guest subnet on the permit line)
ip access-list extended GUEST-IN
 remark Guests may not reach any internal network
 deny   ip any 10.0.0.0 0.255.255.255 log
 remark Guests may reach the internet (and the DMZ) only
 permit ip 10.10.40.0 0.0.0.255 any

! HQ-DSW, applied: interface Vlan30 / ip access-group STAFF-IN in
! (BR1/BR2: same ACL on G0/0.30, with that site's staff subnet on the permit line)
ip access-list extended STAFF-IN
 remark Staff may not reach finance
 deny   ip any 10.10.20.0 0.0.0.255 log
 permit ip 10.10.30.0 0.0.0.255 any

! EDGE, applied: interface G0/1 / ip access-group OUTSIDE-IN in
ip access-list extended OUTSIDE-IN
 remark Public web server (static NAT 203.0.113.5 -> 172.16.1.10)
 permit tcp any host 203.0.113.5 eq www
 permit tcp any host 203.0.113.5 eq 443
 remark Return traffic for connections started from inside (PAT)
 permit tcp any host 203.0.113.2 established
 permit icmp any host 203.0.113.2 echo-reply
 deny   ip any any log

! Every device, applied: line vty 0 4 (and 5 15 on switches) / access-class MGMT-ONLY in
ip access-list standard MGMT-ONLY
 permit 10.10.10.0 0.0.0.255
 deny   any log
```

Why the permit lines name a **source subnet** instead of `any`: a guest PC spoofing a staff
address is still dropped. It also keeps the checker's "overly permissive rule" check
(ACL-02, which flags `permit ip any any`) quiet on the clean baseline.

Note: on Cisco IOS, an **inbound** ACL on the outside interface is checked **before** NAT
translates the destination. That's why `OUTSIDE-IN` matches the public address 203.0.113.5, not 172.16.1.10.

### NAT on EDGE

```
interface G0/0
 ip nat inside
interface G0/2
 ip nat inside
interface G0/1
 ip nat outside
ip access-list standard NAT-INSIDE
 permit 10.0.0.0 0.255.255.255
ip nat inside source list NAT-INSIDE interface G0/1 overload
ip nat inside source static 172.16.1.10 203.0.113.5
```

## 6. Hardening baseline (apply to every router and switch)

The hardening checks (HRD-01..15) should find **nothing** on the clean baseline:

```
service password-encryption
enable secret <your-secret>
username admin privilege 15 secret <your-secret>
aaa new-model
aaa authentication login default local
ip domain-name netposture.lab
crypto key generate rsa     (choose 1024 or 2048 bits; not shown in running-config)
ip ssh version 2
no ip http server
banner motd ^Authorised access only. Activity is logged.^
logging host 10.10.50.30
ntp server 10.10.50.30
!
line con 0
 exec-timeout 5 0
line vty 0 4
 access-class MGMT-ONLY in
 transport input ssh
 exec-timeout 10 0
```

Plus:
- **EDGE G0/1** (internet-facing): `no cdp enable`.
- **Switches**: shut down every unused port; on trunks set `switchport mode trunk`,
  `switchport trunk native vlan 999`, `switchport nonegotiate`; on access ports set
  `switchport mode access`.
- **No SNMP** in the baseline (bug B14 adds `snmp-server community public`).

## 7. Building the lab from the baseline configs

The 9 files in `lab/baseline/configs/` were written from this document and checked with Batfish
(every OSPF session up, 10 key flows behaving as in section 5). To build the lab in Packet Tracer from them:

1. Place the devices and cables from section 2. Add the **HWIC-2T** module to CORE, BR1 and BR2
   with the router **powered off**. Put the **DCE** end of each serial cable on CORE.
2. On each device: open the **CLI** tab, type `enable` then `configure terminal`, and paste the file
   **a section at a time** (PT can drop lines if you paste too much at once).
3. **Change these two lines before pasting.** The files hold a password *hash*, which PT may not
   accept as input. Type a plain-text password instead:
   `enable secret <your-password>` and `username admin privilege 15 secret <your-password>`.
   (The hash in the files is a well-known lab example. Never reuse it on real equipment.)
4. Run `crypto key generate rsa` (choose 1024 bits). SSH needs a key, and the key never
   appears in `show running-config`, so it isn't in the files.
5. Give the PCs and servers static IPs from section 3 (gateway = the `.1` of their subnet).
6. `aaa new-model` means even the console asks for a login now: use `admin` and your password.

## 8. Exporting configs

For each of the 9 network devices (ISP, EDGE, CORE, HQ-DSW, HQ-ASW, BR1, BR1-SW, BR2, BR2-SW):

1. Open the device's **CLI** tab, `enable`, `show running-config`, and copy the whole output.
   (The **Config** tab's "Export" button for the running config also works.)
2. Save it as `lab/baseline/configs/<HOSTNAME>.cfg`, e.g. `EDGE.cfg`.
3. Before saving, check the PC end-devices work: the Admin PC can SSH to a loopback, the Guest PC can't
   ping 10.10.50.10, and the Staff PC can't ping 10.10.20.10.

Then run `netposture scan lab/baseline` to see what Batfish could and couldn't parse.
