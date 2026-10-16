// nodebulk_test.go —— Q15 节点档出口速率(config.BWLimit.NodeBulkBps)回归:
// 默认值锚定、0=不限速放行、负值拒绝。
package config

import "testing"

// TestBWLimitDefault —— 节点档默认 10MB/s(= 「100Mbps 出口 × 80%」示例占位值)。
func TestBWLimitDefault(t *testing.T) {
	c := Default()
	if c.BWLimit.NodeBulkBps != 10*MiB {
		t.Errorf("node_bulk_bps = %d,期望 %d(Q15:出口标称×80%%,示例 100Mbps)", c.BWLimit.NodeBulkBps, 10*MiB)
	}
}

// TestBWLimitValidate —— 0 表示该档不限速(放行);负值非法(拒绝)。
func TestBWLimitValidate(t *testing.T) {
	c := Default()
	c.BWLimit.NodeBulkBps = 0
	if err := c.Validate(); err != nil {
		t.Errorf("node_bulk_bps=0(不限速)应通过 Validate,实际 %v", err)
	}
	c.BWLimit.NodeBulkBps = -1
	if err := c.Validate(); err == nil {
		t.Error("node_bulk_bps=-1 应被 Validate 拒绝(Q15 须 ≥0)")
	}
}
