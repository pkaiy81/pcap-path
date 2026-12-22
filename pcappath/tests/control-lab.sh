#!/bin/sh
# Runs inside a container (see SCRIPTS.md section 7): r1 - switch - r2 with BGP and BFD (bird), and TLS handshakes that fail (openssl). Argument: bfd, hold, as or tls
O=/out; T=/tmp/w; mkdir -p $T; cd $T
for n in r1 sw r2; do ip netns add $n; ip -n $n link set lo up; done
ip link add eth0 netns r1 type veth peer name p1 netns sw; ip link add p2 netns sw type veth peer name eth0 netns r2
ip -n sw link add br0 type bridge; for p in p1 p2; do ip -n sw link set $p master br0 up; done; ip -n sw link set br0 up
ip -n r1 addr add 10.9.0.1/24 dev eth0; ip -n r2 addr add 10.9.0.2/24 dev eth0; ip -n r1 link set eth0 up; ip -n r2 link set eth0 up
conf(){ cat > r$1.conf <<C
router id 10.9.0.$1;
protocol device {}
protocol static { ipv4; route 10.10$1.0.0/24 blackhole; }
protocol bfd { interface "eth0" { interval 200 ms; multiplier 3; }; }
protocol bgp b { local 10.9.0.$1 as 6500$1; neighbor 10.9.0.$2 as $3; hold time 9; keepalive time 3; connect delay time 1; connect retry time 2; error wait time 1, 2; $4 ipv4 { import all; export all; }; }
C
}
up(){ ip netns exec r$1 bird -c r$1.conf -s r$1.ctl; }
dn(){ ip netns exec r$1 birdc -s r$1.ctl down >/dev/null; }
cap(){ for i in 1 2; do ip netns exec r$i tcpdump -i eth0 -U -s 0 -w $O/$1-r$i.pcap 'not ip6' 2>/dev/null & done; sleep 1; }
stop(){ sleep 1; pkill tcpdump; sleep .5; }
case $1 in
bfd)  # BFD brings BGP down when the switch drops r2 -> r1
  conf 1 2 65002 "bfd on;"; conf 2 1 65001 "bfd on;"; cap bfd; up 1; up 2; sleep 9
  ip netns exec sw tc qdisc add dev p1 root netem loss 100%; sleep 3; ip netns exec sw tc qdisc del dev p1 root; sleep 9; stop;;
hold) # no BFD: hold timer, both directions dropped
  conf 1 2 65002; conf 2 1 65001; cap hold; up 1; up 2; sleep 7
  for p in p1 p2; do ip netns exec sw tc qdisc add dev $p root netem loss 100%; done; sleep 11; for p in p1 p2; do ip netns exec sw tc qdisc del dev $p root; done; sleep 9; stop;;
as)   # wrong AS, then an administrative shutdown and a killed router
  conf 1 2 65009; conf 2 1 65001; cap as; up 1; up 2; sleep 6; stop; dn 1; dn 2; sleep 1
  conf 1 2 65002 "bfd on;"; conf 2 1 65001 "bfd on;"; cap kill; up 1; up 2; sleep 8; ip netns exec r1 birdc -s r1.ctl disable b >/dev/null; sleep 2; ip netns exec r1 birdc -s r1.ctl enable b >/dev/null; sleep 7; pkill -9 -f r2.conf; sleep 3; stop;;
tls)
  openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=app.example 2>/dev/null
  cap tls; srv(){ ip netns exec r2 openssl s_server -accept $1 -cert c.pem -key k.pem -quiet $2 $3 $4 >/dev/null 2>&1 & }
  srv 443 -www; srv 8443 -tls1_2; srv 9443 -tls1_2 -Verify 1; srv 7443 -tls1_3 -www; ip netns exec r2 python3 -m http.server 8080 >/dev/null 2>&1 &
  sleep 2; c(){ echo | timeout 3 ip netns exec r1 openssl s_client -connect 10.9.0.2:$1 -servername app.example $2 $3 $4 $5 $6 >/dev/null 2>&1; }
  c 443; c 443 -tls1_2                                   # good
  c 443 -verify_return_error -CAfile /etc/ssl/cert.pem   # 1.3: client rejects the certificate
  c 8443 -verify_return_error; c 8443 -tls1_3; c 9443    # 1.2: unknown CA; version; client certificate missing
  c 8080                                                 # plain HTTP on the port
  ip netns exec r2 python3 -c '
import socket,time
for p,m in((7001,0),(7002,1)):
    s=socket.socket();s.setsockopt(1,2,1);s.bind(("",p));s.listen()
    globals()["s%d"%m]=s
a=s0.accept()[0];a.recv(4000);a.close()
b=s1.accept()[0];time.sleep(6)' & 
  sleep .5; c 7001; c 7002; sleep 3; stop;;
esac
chown -R 1000:1000 $O
