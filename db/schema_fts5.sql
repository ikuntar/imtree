-- ============================================================================
-- imtree 数据层 —— SQLite 专有部分:FTS5 全文索引 + 增量同步触发器
-- ----------------------------------------------------------------------------
-- 来源依据:
--   DESIGN.md §7 判定点(搜索=客户端本地做,SQLite FTS5 external-content)
--   PARAMS.md Q16(FTS5 external-content + 触发器增量;中文 trigram tokenizer;
--                墓碑行(kind='revoke')不进索引;撤回时从索引删除)
-- 迁 PG 取舍:本文件整体替换为 tsvector + GIN 方案;标准部分(schema.sql)不动。
--   external-content 的联接键 = messages 的隐式 rowid(schema.sql 头注释第 8 条
--   明确 messages 不加 WITHOUT ROWID,两文件必须配套)。
-- ============================================================================

-- trigram tokenizer:对中文按 3 字符滑窗切分,无需分词器,LIKE '%子串%' 级
-- 的子串搜索能力;短查询(<3 字符)退化为前缀/精确——应用层提示即可。
CREATE VIRTUAL TABLE messages_fts USING fts5(
  body,
  content='messages',
  content_rowid='rowid',
  tokenize='trigram'
);

-- ----------------------------------------------------------------------------
-- 增量同步触发器(insert/update/delete 全覆盖,索引永远与 messages 正文一致)
-- ----------------------------------------------------------------------------

-- 新消息入索引;墓碑(revoke)与空正文不进索引(Q16)
CREATE TRIGGER trg_messages_fts_ai AFTER INSERT ON messages
WHEN NEW.kind != 'revoke' AND NEW.body IS NOT NULL AND NEW.body != ''
BEGIN
  INSERT INTO messages_fts(rowid, body) VALUES (NEW.rowid, NEW.body);
END;

-- 原地更新(撤回等):先摘旧值,再由下一条触发器挂新值(消息编辑已移除,
-- kind 变更仅撤回;AU 触发器保留供合法更新路径维护索引)。
-- external-content 的删除必须用 'delete' 命令并给出旧值,普通 DELETE 无效。
CREATE TRIGGER trg_messages_fts_au_del AFTER UPDATE OF body, kind ON messages
WHEN OLD.body IS NOT NULL AND OLD.body != ''
BEGIN
  INSERT INTO messages_fts(messages_fts, rowid, body)
  VALUES ('delete', OLD.rowid, OLD.body);
END;

CREATE TRIGGER trg_messages_fts_au_ins AFTER UPDATE OF body, kind ON messages
WHEN NEW.kind != 'revoke' AND NEW.body IS NOT NULL AND NEW.body != ''
BEGIN
  INSERT INTO messages_fts(rowid, body) VALUES (NEW.rowid, NEW.body);
END;

-- 行物理删除(仅 tombstone 超保留期才会发生)→ 同步摘除索引
CREATE TRIGGER trg_messages_fts_ad AFTER DELETE ON messages
WHEN OLD.body IS NOT NULL AND OLD.body != ''
BEGIN
  INSERT INTO messages_fts(messages_fts, rowid, body)
  VALUES ('delete', OLD.rowid, OLD.body);
END;

-- ----------------------------------------------------------------------------
-- 运维备忘(应用层实现,DDL 不表达):
--   搜索:SELECT m.conv_id, m.seq FROM messages_fts f JOIN messages m
--         ON m.rowid = f.rowid WHERE messages_fts MATCH ? ORDER BY rank;
--   重建:INSERT INTO messages_fts(messages_fts) VALUES ('rebuild');
--   (schema 升级/恢复后跑一次;日常增量由触发器保证,无重建窗口)
-- ============================================================================
