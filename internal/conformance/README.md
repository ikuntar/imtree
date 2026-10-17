# 协议一致性向量映射(TV-01..12)

来源:docs/PROTOCOL.md 冻结版「测试向量」节(303-362 行)。判定格式:输入/期望/判定。
本目录 conformance_test.go 用**真组件**(真 sqlite store、真 auth/pki、真 api 帧会话)
自动化其中六条;其余五条由既有包测覆盖,一条待 yamux 多流升级。

| 向量 | 主题 | 自动化位置 | 状态 |
|------|------|-----------|------|
| TV-01 | client_msg_id 幂等(三发同 seq,2/3 duplicate,表恰一行) | conformance_test.go TestTV01_幂等 | ✅ |
| TV-02 | since_seq 补拉恰好(101-110 分批,has_more 先真后假) | conformance_test.go TestTV02_补拉恰好 | ✅ |
| TV-03 | seq 空洞检出不跳洞(游标停洞前) | conformance_test.go TestTV03_空洞不跳 | ✅ |
| TV-04 | 并发 seq 唯一(双用户各 50 条,无重无洞连缤) | conformance_test.go TestTV04_并发seq唯一 | ✅ |
| TV-05 | 流复用交错(8 流交错 DATA 不串流;并发闸 ACK 错峰) | internal/api stream_multi_test.go + J5 真链 8 流 | ✅ |
| TV-06 | L1 过期拒(不消耗状态) | internal/auth auth_test.go TestL1ExpiredNoConsume | ✅ |
| TV-07 | L2 refresh 重用→全会话吊销 | internal/auth auth_test.go TestRefreshReuseRevokesAll | ✅ |
| TV-08 | 墓碑不破补拉(5 条连缤,墓碑形态,max_seq 不变,幂等读) | conformance_test.go TestTV08_墓碑不破补拉 | ✅ |
| TV-09 | GC 不误删 hold 文件 | internal/files files_test.go(hold 免疫 GC 用例) | ✅ |
| TV-10 | SVC_LIST 兼容窗(未知字段/未知 proto 容忍,id 稳定改名不失配) | conformance_test.go TestTV10_兼容窗 | ✅ |
| TV-11 | 帧字节级一致(长度前缀大端/2 进 2 出不粘不拆) | internal/frame frame_test.go | ✅ |
| TV-12 | 设备绑定凭证跨设备拒(ERR_DEVICE_MISMATCH) | internal/auth auth_test.go TestBindL1DeviceMismatch | ✅ |

## 实现期发现的测试侧坑(供后人)

- 并发会话必须各持唯一 device_id:同 device_id 会触发 §3.4 顶号互踢(正确语义)。
- 同会话成员间发消息会触发投递广播帧(§4)穿插在 ACK 前,收包须按帧型解复用。
- 提供方会话会收到哑管道透传的 STREAM_OPEN/CLOSE/DATA(§6.2 原样转发),
  等 ACK 须跳过透传帧。
