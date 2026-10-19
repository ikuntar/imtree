// grp_test.go(frame):群成员管理帧载荷校验(GRP_ADD/KICK/LEAVE)与 PULL_RESP
// members 字段保真(缺口补齐:0x21/0x22/0x23 + PULL_RESP.members)。
package frame

import (
	"testing"
)

func TestGrpPayloadValidate(t *testing.T) {
	cv, u := "c1", "u2"

	// GRP_ADD:conv_id 必填、members 非空且 ≤MaxGroupMembers
	if err := (&GrpAddPayload{ConvID: &cv, Members: []string{"u2"}}).Validate(); err != nil {
		t.Fatalf("合法 GRP_ADD 不应报错: %v", err)
	}
	if err := (&GrpAddPayload{Members: []string{"u2"}}).Validate(); err == nil {
		t.Fatal("GRP_ADD 缺 conv_id 应报错")
	}
	if err := (&GrpAddPayload{ConvID: &cv}).Validate(); err == nil {
		t.Fatal("GRP_ADD 空 members 应报错")
	}
	// L-6:单帧 members 数超上限不属帧非法(帧边界完好),交由 api 层业务拒绝
	// (ERR_BAD_REQUEST,不断连),帧层 Validate 必须放行。
	big := make([]string, MaxGroupMembers+1)
	if err := (&GrpAddPayload{ConvID: &cv, Members: big}).Validate(); err != nil {
		t.Fatalf("超上限 members 帧层应放行(业务层拒),实际 %v", err)
	}

	// GRP_KICK:conv_id + user_id 必填
	if err := (&GrpKickPayload{ConvID: &cv, UserID: &u}).Validate(); err != nil {
		t.Fatalf("合法 GRP_KICK 不应报错: %v", err)
	}
	if err := (&GrpKickPayload{ConvID: &cv}).Validate(); err == nil {
		t.Fatal("GRP_KICK 缺 user_id 应报错")
	}

	// GRP_LEAVE:conv_id 必填
	if err := (&GrpLeavePayload{ConvID: &cv}).Validate(); err != nil {
		t.Fatalf("合法 GRP_LEAVE 不应报错: %v", err)
	}
	if err := (&GrpLeavePayload{}).Validate(); err == nil {
		t.Fatal("GRP_LEAVE 缺 conv_id 应报错")
	}
}

func TestPullRespMembersRoundTrip(t *testing.T) {
	cv := "c1"
	f := MustJSONFrame(TypePullResp, 1, PullRespPayload{ConvID: &cv, Members: []string{"u1", "u2"}})
	var out PullRespPayload
	if err := f.DecodeJSON(&out); err != nil {
		t.Fatal(err)
	}
	if len(out.Members) != 2 || out.Members[0] != "u1" || out.Members[1] != "u2" {
		t.Fatalf("members 字段保真失败: %v", out.Members)
	}
}
