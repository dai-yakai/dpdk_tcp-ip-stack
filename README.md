# Setting
1. Use DPDK-19.08.2
2. Export environment variable
```shell
export RTE_SDK=/home/dpdk-stable-19.08.2
export RTE_TARGET=x86_64-native-linux-gcc
export LD_LIBRARY_PATH=$PWD/build:$RTE_SDK/$RTE_TARGET/lib:$LD_LIBRARY_PATH

export USTACK_EAL_ARGS="-l 0-2 -n 4 --proc-type=primary --file-prefix=ustack"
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

# APP
## QUIC transport protocol(UDP)
Quiche-0.29.3(https://github.com/cloudflare/quiche) is tested in P-stack.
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
 python3 examples/http3_client.py   --ca-certs /tmp/quic.crt   https://192.168.137.225:4433/index.html

```

## Redis(Long TCP connection)
Redis-8.0.0 is tested in P-stack. 
```shell

```


## Nginx(Short TCP connection)
Nginx-1.26.2 is tested in P-stack.
```shell
LD_PRELOAD=$PWD/build/libustack.so /home/d/nginx-debug/sbin/nginx -c /tmp/nginx-ustack.conf
```

## FRR
```shell
ip link add ustack0 type dummy
ip addr add 192.168.137.225/32 dev ustack0
ip link set ustack0 up
```

```shell
LD_PRELOAD=/home/d/dpdk/patronus-stack/build/libustack.so /usr/lib/frr/bgpd   -f /tmp/bgpd-r1.conf   -A 127.0.0.1   -n   --log stdout   --log-level debug
```