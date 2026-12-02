把 TURN 服务器（RFC 6062，TCP 中继）转成本地 SOCKS5 代理。

用法

默认在 127.0.0.1:8000 侦听 SOCKS5：

./tugo -server 服务器地址:3478 -u username -p password

可选参数：

-sp 8000      # 本地 SOCKS5 端口

-sh 127.0.0.1 # 本地 SOCKS5 监听地址（局域网共用可填 0.0.0.0）

说明

TCP（CONNECT）：Allocate(REQUESTED-TRANSPORT=TCP) + CreatePermission + Connect 在控制连接上批量发送，

第二条连接做 ConnectionBind，之后数据直接跑在这条 TCP 上。每条 SOCKS 连接 = 一条独立 allocation。

UDP（UDP ASSOCIATE）：Allocate(REQUESTED-TRANSPORT=UDP)，数据走 Send/Data Indication；

一条 allocation 复用该客户端的所有 UDP 目标（每个目标 IP 建一次 permission），DNS/QUIC 都走这里。

- 保活：Refresh 按 lifetime 的 0.8 倍触发（下限 1s），CreatePermission 每 220s 刷新一次；
- 
401 的 REALM/NONCE 按服务器缓存 5 分钟，后续连接省掉一次往返。
  
- 目标地址只支持 IPv4（XOR-PEER-ADDRESS 只发 v4），域名在本地解析成 A 记录。
