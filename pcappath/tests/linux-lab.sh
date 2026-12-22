#!/bin/sh
# Runs inside a container (see the header of SCRIPTS.md section 7). Builds one scenario in network namespaces and captures at several points at once.
O=/out/$1; mkdir -p $O; rm -f $O/*.pcap
ns(){ for n in "$@"; do ip netns add $n; ip -n $n link set lo up; done; }
fwd(){ for n in "$@"; do ip netns exec $n sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward; for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done'; done; }
lnk(){ ip link add $2 netns $1 type veth peer name $4 netns $3; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
ad(){ ip -n $1 addr add $3 dev $2; }
X(){ n=$1; shift; ip netns exec $n "$@"; }
cap(){ X $1 tcpdump -i $2 -U -s 0 -w $O/$3.pcap "${4:-not ip6 and not (ether proto 0x88cc)}" 2>/dev/null & }
srv(){ X $1 sh -c 'cd /tmp && python3 -m http.server 80 >/dev/null 2>&1 &'; }
web(){ X $1 curl -s -o /dev/null -m 2 http://$2:${3:-80}/ ; }
end(){ sleep 1; pkill tcpdump; sleep 1; pkill -f http.server; for n in $(ip netns list | cut -d' ' -f1); do ip netns pids $n | xargs -r kill 2>/dev/null; ip netns del $n; done; ls -la $O; }
mount -o remount,rw /proc/sys 2>/dev/null
TP=
gen(){ "$@" & TP="$TP $!"; }   # traffic generators; tcpdump is not waited for

case $1 in
routed)   # client - r1 (SNAT) - sw (L2 bridge) - r2 - server
  ns cl r1 sw r2 sv; fwd r1 r2
  lnk cl eth0 r1 e0; lnk r1 e1 sw p1; lnk sw p2 r2 e0; lnk r2 e1 sv eth0
  X sw ip link add br0 type bridge; X sw ip link set p1 master br0; X sw ip link set p2 master br0; X sw ip link set br0 up
  ad cl eth0 10.0.1.10/24; X cl ip route add default via 10.0.1.1
  ad r1 e0 10.0.1.1/24; ad r1 e1 172.16.0.1/24; X r1 ip route add 10.0.2.0/24 via 172.16.0.2
  X r1 nft add table ip nat; X r1 nft add chain ip nat post '{ type nat hook postrouting priority 100; }'; X r1 nft add rule ip nat post oif e1 masquerade
  ad r2 e0 172.16.0.2/24; ad r2 e1 10.0.2.1/24; X r2 ip link set e1 mtu 1400; X sv ip link set eth0 mtu 1400
  ad sv eth0 10.0.2.20/24; X sv ip route add default via 10.0.2.1; srv sv
  X r2 nft add table inet f; X r2 nft add chain inet f fw '{ type filter hook forward priority 0; }'
  cap cl eth0 cl-eth0; cap r1 e0 r1-e0; cap r1 e1 r1-e1; cap sw p2 sw-p2; cap r2 e1 r2-e1; sleep 2
  gen X cl ping -q -i 0.2 -c 100 10.0.2.20  
  gen sh -c 'for k in $(seq 1 30); do ip netns exec cl curl -s -o /dev/null -m 2 http://10.0.2.20/; sleep 0.6; done'
  sleep 5;  X r2 nft add rule inet f fw ip saddr 172.16.0.1 drop; sleep 2; X r2 nft flush chain inet f fw    # drop inside r2
  sleep 2;  X cl ping -q -M do -s 1450 -c 3 -i 0.3 10.0.2.20 >/dev/null                                   # MTU too small after r2
  sleep 1;  web cl 10.0.2.20 81; web cl 10.0.2.20 81                                                      # closed port: RST
  sleep 1;  X r2 tc qdisc add dev e1 root netem delay 60ms; sleep 2; X r2 tc qdisc del dev e1 root        # slow link
  wait $TP; end ;;

evpn)     # hA - leaf1 =VXLAN L3VNI 50001= spine = leaf2 - hB, anycast gateway 00:00:5e:00:01:01, symmetric IRB
  ns hA leaf1 spine leaf2 hB; fwd leaf1 spine leaf2
  lnk hA eth0 leaf1 pa; lnk leaf1 upl spine s1; lnk spine s2 leaf2 upl; lnk leaf2 pb hB eth0
  ad spine s1 172.16.1.2/30; ad spine s2 172.16.2.2/30; X spine ip route add 9.9.9.1/32 via 172.16.1.1; X spine ip route add 9.9.9.2/32 via 172.16.2.1
  for k in 1 2; do L=leaf$k; o=$((3-k)); P=$([ $k = 1 ] && echo pa || echo pb); S=$([ $k = 1 ] && echo 1 || echo 2)
    ad $L lo 9.9.9.$k/32; ad $L upl 172.16.$k.1/30; X $L ip route add 9.9.9.$o/32 via 172.16.$k.2
    X $L ip link add br$k type bridge; X $L ip link set br$k address 00:00:5e:00:01:01; X $L ip link set $P master br$k; X $L ip link set br$k up; ad $L br$k 10.1.$k.1/24
    X $L ip link add vx50001 type vxlan id 50001 local 9.9.9.$k dstport 4789 nolearning
    X $L ip link add brl3 type bridge; X $L ip link set brl3 address 00:00:00:01:00:0$k; X $L ip link set vx50001 master brl3; X $L ip link set vx50001 up; X $L ip link set brl3 up
    X $L ip route add 10.1.$o.0/24 via 9.9.9.$o dev brl3 onlink
    X $L ip neigh add 9.9.9.$o lladdr 00:00:00:01:00:0$o dev brl3 nud permanent
    X $L bridge fdb add 00:00:00:01:00:0$o dev vx50001 master static
    X $L bridge fdb add 00:00:00:01:00:0$o dev vx50001 dst 9.9.9.$o self permanent
  done
  ad hA eth0 10.1.1.10/24; X hA ip route add default via 10.1.1.1; ad hB eth0 10.1.2.20/24; X hB ip route add default via 10.1.2.1; srv hB
  X leaf2 nft add table inet f; X leaf2 nft add chain inet f in '{ type filter hook input priority 0; }'
  cap leaf1 pa leaf1-a; cap leaf1 upl leaf1-upl; cap spine s2 spine-s2; cap leaf2 pb leaf2-b; sleep 2
  gen X hA ping -q -i 0.2 -c 80 10.1.2.20 
  gen sh -c 'for k in $(seq 1 25); do ip netns exec hA curl -s -o /dev/null -m 2 http://10.1.2.20/; sleep 0.6; done'
  sleep 6; X leaf2 nft add rule inet f in udp dport 4789 drop; sleep 2; X leaf2 nft flush chain inet f in    # leaf2 drops VXLAN
  wait $TP; end ;;

mpls)     # ce1 - pe1 - p - pe2 - ce2 with static labels 100->101 and 200->201
  ns ce1 pe1 p pe2 ce2; fwd pe1 p pe2
  python3 -c 'import socket; socket.socket(28, socket.SOCK_DGRAM)' 2>/dev/null   # loads mpls_router
  lnk ce1 eth0 pe1 pa; lnk pe1 pb p pa; lnk p pb pe2 pa; lnk pe2 pb ce2 eth0
  for n in pe1 p pe2; do X $n sh -c 'echo 1000 > /proc/sys/net/mpls/platform_labels; for i in pa pb; do echo 1 > /proc/sys/net/mpls/conf/$i/input; done'; done
  ad ce1 eth0 10.1.1.10/24; X ce1 ip route add default via 10.1.1.1; ad ce2 eth0 10.2.2.20/24; X ce2 ip route add default via 10.2.2.1; srv ce2
  ad pe1 pa 10.1.1.1/24; ad pe1 pb 172.16.1.1/30; ad p pa 172.16.1.2/30; ad p pb 172.16.2.1/30; ad pe2 pa 172.16.2.2/30; ad pe2 pb 10.2.2.1/24
  X pe1 ip route add 10.2.2.0/24 encap mpls 100 via 172.16.1.2; X p ip -f mpls route add 100 as 101 via inet 172.16.2.2; X pe2 ip -f mpls route add 101 via inet 10.2.2.20 dev pb
  X pe2 ip route add 10.1.1.0/24 encap mpls 200 via 172.16.2.1; X p ip -f mpls route add 200 as 201 via inet 172.16.1.1; X pe1 ip -f mpls route add 201 via inet 10.1.1.10 dev pa
  cap pe1 pa pe1-a; cap pe1 pb pe1-b; cap p pb p-b; cap pe2 pb pe2-b; sleep 2
  gen X ce1 ping -q -i 0.2 -c 40 10.2.2.20
  gen sh -c 'for k in $(seq 1 10); do ip netns exec ce1 curl -s -o /dev/null -m 2 http://10.2.2.20/; sleep 0.5; done'
  wait $TP; end ;;

gre|ipip) # hA - gA =tunnel= gB - hB over an underlay bridge; gA and gB mirror their host ports to a collector by ERSPAN
  ns hA gA core gB hB col; fwd gA gB
  lnk hA eth0 gA pa; lnk gB pa hB eth0; lnk gA ul core p1; lnk gB ul core p2; lnk col eth0 core p3
  X core ip link add br0 type bridge; for i in p1 p2 p3; do X core ip link set $i master br0; done; X core ip link set br0 up
  ad gA ul 172.16.1.1/24; ad gB ul 172.16.1.2/24; ad col eth0 172.16.1.9/24
  X gA ip tunnel add t1 mode $1 local 172.16.1.1 remote 172.16.1.2; X gB ip tunnel add t1 mode $1 local 172.16.1.2 remote 172.16.1.1
  ad gA t1 192.168.99.1/30; ad gB t1 192.168.99.2/30; X gA ip link set t1 up; X gB ip link set t1 up
  ad hA eth0 10.1.1.10/24; X hA ip route add default via 10.1.1.1; ad gA pa 10.1.1.1/24; X gA ip route add 10.2.2.0/24 dev t1
  ad hB eth0 10.2.2.20/24; X hB ip route add default via 10.2.2.1; ad gB pa 10.2.2.1/24; X gB ip route add 10.1.1.0/24 dev t1; srv hB
  if [ $1 = gre ]; then
    X gA ip link add sp type erspan seq key 1 local 172.16.1.1 remote 172.16.1.9 erspan_ver 1 erspan 1
    X gB ip link add sp type erspan seq key 2 local 172.16.1.2 remote 172.16.1.9 erspan_ver 2 erspan_dir ingress erspan_hwid 7
    for g in gA gB; do X $g ip link set sp up; X $g tc qdisc add dev pa clsact; X $g tc filter add dev pa ingress matchall action mirred egress mirror dev sp; X $g tc filter add dev pa egress matchall action mirred egress mirror dev sp; done
    cap col eth0 collector 'ip proto 47'
  fi
  cap gA pa gA-a; cap gA ul gA-u; cap gB pa gB-a; sleep 2
  gen X hA ping -q -i 0.2 -c 40 10.2.2.20
  gen sh -c 'for k in $(seq 1 10); do ip netns exec hA curl -s -o /dev/null -m 2 http://10.2.2.20/; sleep 0.5; done'
  wait $TP; end ;;
esac
