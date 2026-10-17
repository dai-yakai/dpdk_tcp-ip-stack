# Setting
1. Use DPDK-19.08.2
2. Export environment variable
```shell
export RTE_SDK=/home/dpdk-stable-19.08.2
export RTE_TARGET=x86_64-native-linux-gcc
export LD_LIBRARY_PATH=$PWD/build:$RTE_SDK/$RTE_TARGET/lib:$LD_LIBRARY_PATH

export USTACK_EAL_ARGS="-l 0-2 -n 4 --proc-type=primary --file-prefix=ustack --log-level=error"

sudo ethtool -K ens160 tso off gso off gro off
```
3. Set DPDK NIC
```shell
cd ./usertools
bash init_dpdk.sh [NIC device name]
```

4. Make Dynamic Link Library(DLL)
```shell
make -f Makefile.lib
```

# Test result
## 结果汇总
|    QPS    |  内核   |          DPDK           |
| :-------: | :-----: | :---------------------: |
| redis SET | 5985.87 |  5522.73（+**8.39%**）  |
|   Nginx   | 8293.73 | 10043.53（+**21.10%**） |
|   QUIC    |   135   |   383（+**183.7%**）    |
## redis
```
# test command
./redis-benchmark -h 192.168.137.224 -p 6379 -n 1000000 -c 1 -P 1 SET DAI1 1
```


linux kernal 366300.38
DPDK 83682.01      

# APP
## QUIC transport protocol(UDP)
aioquic-1.3.0(https://github.com/aiortc/aioquic) is tested in P-stack.
```shell
cd ./app
git clone https://github.com/aiortc/aioquic.git
cd aioquic
python3 -m pip install -e .


openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /tmp/quic.key \
  -out /tmp/quic.crt \
  -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:192.168.137.225"

# UDP server
LD_PRELOAD=/home/d/dpdk/patronus-stack/build/libustack.so \
python3 /home/aioquic/examples/http3_server.py \
  --certificate /tmp/quic.crt \
  --private-key /tmp/quic.key \
  --host 192.168.137.225 \
  --port 4433
# UDP client
python3 examples/http3_client.py  --insecure https://192.168.137.225:4433/index.html

./zrk --http3 -k -c10 -d30s --closed --latency --plain   https://192.168.137.225:4433/index.html
```
![result](/assets/Quic_server.png)
![result](/assets/Quic_client.png)

## Redis(Long TCP connection)
Redis-8.0.0 is tested in P-stack. 
1. An example configure file for redis
```C
bind 192.168.137.225
port 6379
protected-mode no
daemonize no
save ""
appendonly no
io-threads 2
```
2. Starting commands
```shell
LD_PRELOAD=$PWD/build/libustack.so /home/d/redis-8.10.1/src/redis-server $PWD/app/config/redis_config.conf

./redis-benchmark -h 192.168.137.225 -p 6379 -n 100000 -c 10 -P 1 SET DAI1 1
```
![result](/assets/redis_start.png)
![result](/assets/redis_result.png)

## Nginx(Short TCP connection)
Nginx-1.26.2 is tested in P-stack.
### Setting
1. An example configure file for Nginx 
```C
daemon off;
master_process off;
worker_processes 1;

events {
    worker_connections 1024;
    use epoll;
}

http {
    access_log off;
    error_log /dev/stderr info;

    server {
        listen 6379;
        server_name _;

        location / {
            return 200 "hello ustack nginx\n";
        }
    }
}
```
2. Starting commands
```shell
LD_PRELOAD=$PWD/build/libustack.so /home/d/nginx-debug/sbin/nginx -c $PWD/app/config/nginx_config.conf

curl -v http://192.168.137.225:6379/

./wrk -t2 -c100 -d30s --latency http://192.168.137.225:6379/

```
![result](/assets/nginx_start.png)
![result](/assets/nginx_result.png)

## FRR
### Setting
1. Adding dummy interface(bound to DPDK) for FRR recognition
```shell
ip link add ustack0 type dummy
ip addr add 192.168.137.225/32 dev ustack0
ip link set ustack0 up
```
2. An configure file example for FRR:
```C
hostname r1
password zebra
enable password zebra
log stdout debugging

router bgp 65001
 bgp router-id 1.1.1.1
 no bgp ebgp-requires-policy
 neighbor 192.168.137.223 remote-as 65002
```
3. Starting commands
```shell
# R1
LD_PRELOAD=/home/d/dpdk/patronus-stack/build/libustack.so /usr/lib/frr/bgpd   -f /tmp/bgpd-r1.conf   -A 127.0.0.1   -n   --log stdout   --log-level debug
vtysh -c "show bgp summary"

# R2
/usr/lib/frr/bgpd   -f /tmp/bgpd-r2.conf   -A 127.0.0.1   -n   --log stdout   --log-level debug
vtysh -c "show bgp summary"
```

![result](/assets/R1-start.png)
![result](/assets/R1-result.png)


## iperf3
```shell
LD_PRELOAD=$PWD/build/libustack.so \
iperf3 -s -B 192.168.137.225 -p 5201


iperf3 -c 192.168.137.225 -p 5201 -t 10
```


set environment LD_PRELOAD /home/d/dpdk/patronus-stack/build/libustack.so