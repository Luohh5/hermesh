package acp

import (
	"context"
	"encoding/json"
	"strings"

	sessionv1 "github.com/hermeshai/hermesh/gen/go/hermesh/session/v1"
	"github.com/hermeshai/hermesh/internal/runtime"
)

func (s *session) handleQwenPawPermission(ctx context.Context, params json.RawMessage, reply func(any), replyErr func(int, string)) {
	var p struct {
		ToolCall struct {
			Title    string `json:"title"`
			RawInput struct {
				Command  string `json:"command"`
				Cwd      string `json:"cwd"`
				FilePath string `json:"file_path"`
			} `json:"rawInput"`
		} `json:"toolCall"`
		Options []struct {
			OptionID string `json:"optionId"`
			Kind     string `json:"kind"`
		} `json:"options"`
	}
	if json.Unmarshal(params, &p) != nil {
		replyErr(-32602, "Invalid QwenPaw approval")
		return
	}
	input := p.ToolCall.RawInput
	command, path := input.Command, input.Cwd
	if strings.TrimSpace(command) == "" {
		command, path = "", input.FilePath
		if strings.TrimSpace(path) == "" {
			const message = "QwenPaw approval blocked: the request has no command or file path."
			s.emit(runtime.Event{Kind: runtime.EventNotice, Text: message})
			replyErr(-32602, message)
			return
		}
	}

	// QwenPaw's older allow_once option could persist a rule for the session.
	const once = "allow_this_call"
	var supportsOnce bool
	var reject string
	for _, option := range p.Options {
		if option.Kind == "allow_once" && option.OptionID == once {
			supportsOnce = true
		}
		if option.Kind == "reject_once" {
			reject = option.OptionID
		}
	}
	if !supportsOnce {
		const message = "QwenPaw approval blocked: update QwenPaw to a version that supports one-time approvals in Hermesh."
		s.emit(runtime.Event{Kind: runtime.EventNotice, Text: message})
		replyErr(-32602, message)
		return
	}

	cancel := func() { reply(map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}) }
	if s.spec.Gate == nil {
		cancel()
		return
	}
	name, _, _ := strings.Cut(p.ToolCall.Title, " requires approval")
	res, err := s.spec.Gate(ctx, runtime.ToolGateRequest{
		Delegated: true,
		Kind:      sessionv1.RuntimeRequestKind_RUNTIME_REQUEST_KIND_TOOL_APPROVAL,
		Approval: &sessionv1.ToolApprovalPayload{
			ToolCategory: runtime.QwenPawApprovalCategory,
			ToolName:     name,
			Command:      command,
			TargetPath:   path,
			DiffPreview:  path,
			Reason:       p.ToolCall.Title,
		},
	})
	if err != nil || res.CancelTurn || (!res.Allowed && reject == "") {
		cancel()
		return
	}
	chosen := reject
	if res.Allowed {
		chosen = once
	}
	reply(map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": chosen}})
}
