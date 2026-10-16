// Package auth:P1 账号/凭证层(PROTOCOL §3、PARAMS「凭证与 PKI」+Q10)。
// 覆盖四块:
//
//	① L1 一次性核销码(Crockford base32 ≈130bit,只存 code_hash,单事务核销,
//	   首用绑 cnf 设备公钥;第二台设备拒=TV-12)
//	② L2 凭证(JWT 钉死 EdDSA;access 2h + refresh 7d 滑动续期;轮换即旧失效;
//	   旧 refresh 重用→吊销该用户全部会话+jti 黑名单=TV-07)
//	③ 邀请(invites 单事务核销,affected=0 即失败;每周签发配额;一键吊销;Q10)
//	④ 设备(devices 注册/顶号:同 device_id 旧会话标记 superseded)
//
// 存储约定:复用 db/schema.sql 的 users/devices/invites/audit_log(不改 store 包,
// 经 store.DB 的 InTx/QueryRow/Query 走单写串行化);本包另建两张辅助表
// l1_codes / issued_tokens(schema.sql 未给 L1 码与 jti 黑名单落位面,
// Init 里 CREATE TABLE IF NOT EXISTS,主会话验收后可决定是否并回 DDL)。
// 依赖:只用 stdlib——JWT EdDSA 自实现(RFC 8037),规避 golang-jwt 的
// alg 混淆攻击面,且不需要 go.sum 联网。
package auth
