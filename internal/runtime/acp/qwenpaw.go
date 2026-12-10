package acp

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	sessionv1 "github.com/hermeshai/hermesh/gen/go/hermesh/session/v1"
	"github.com/hermeshai/hermesh/internal/runtime"
)

func (s *session) handleQwenPawPermission(ctx context.Context, params json.RawMessage, reply func(any), replyErr func(int, string)) {
	var p struct {
		ToolCall struct {
			Title    string          `json:"title"`
			RawInput json.RawMessage `json:"rawInput"`
			Meta     struct {
				ExpiresAt *float64 `json:"qwenpaw.approval_expires_at"`
			} `json:"_meta"`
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
	cancel := func() { reply(map[string]any{"outcome": map[string]any{"outcome": "cancelled"}}) }
	if expiresAt := p.ToolCall.Meta.ExpiresAt; expiresAt != nil {
		sec, frac := math.Modf(*expiresAt)
		var stop context.CancelFunc
		ctx, stop = context.WithDeadline(ctx, time.Unix(int64(sec), int64(frac*float64(time.Second))))
		defer stop()
	}
	if ctx.Err() != nil {
		cancel()
		return
	}

	name, _, _ := strings.Cut(p.ToolCall.Title, " requires approval")
	var command, path, preview string
	switch name {
	case "Grep", "Glob":
		var input struct {
			Path           string `json:"path"`
			Pattern        string `json:"pattern"`
			IsRegex        bool   `json:"is_regex"`
			IncludePattern string `json:"include_pattern"`
		}
		if err := json.Unmarshal(p.ToolCall.RawInput, &input); err != nil {
			replyErr(-32602, "Invalid QwenPaw search approval")
			return
		}
		path = cmp.Or(input.Path, s.spec.Workdir)
		if path == "" || input.Pattern == "" {
			const message = "QwenPaw approval blocked: the search requires a path and pattern."
			s.emit(runtime.Event{Kind: runtime.EventNotice, Text: message})
			replyErr(-32602, message)
			return
		}
		preview = fmt.Sprintf("Path: %q\nPattern: %q", path, input.Pattern)
		if name == "Grep" {
			if input.IsRegex {
				preview += "\nMode: regular expression"
			}
			if input.IncludePattern != "" {
				preview += "\nInclude: " + strconv.Quote(input.IncludePattern)
			}
		}
	default:
		var input struct {
			Command  string `json:"command"`
			Cwd      string `json:"cwd"`
			FilePath string `json:"file_path"`
		}
		if len(p.ToolCall.RawInput) != 0 && json.Unmarshal(p.ToolCall.RawInput, &input) != nil {
			replyErr(-32602, "Invalid QwenPaw approval")
			return
		}
		command, path = input.Command, input.Cwd
		if strings.TrimSpace(command) == "" {
			command, path = "", input.FilePath
			if strings.TrimSpace(path) == "" {
				const message = "QwenPaw approval blocked: the request has no command or file path."
				s.emit(runtime.Event{Kind: runtime.EventNotice, Text: message})
				replyErr(-32602, message)
				return
			}
		}
		preview = path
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

	if s.spec.Gate == nil || ctx.Err() != nil {
		cancel()
		return
	}
	res, err := s.spec.Gate(ctx, runtime.ToolGateRequest{
		Delegated: true,
		Kind:      sessionv1.RuntimeRequestKind_RUNTIME_REQUEST_KIND_TOOL_APPROVAL,
		Approval: &sessionv1.ToolApprovalPayload{
			ToolCategory: runtime.QwenPawApprovalCategory,
			ToolName:     name,
			Command:      command,
			TargetPath:   path,
			DiffPreview:  preview,
			Reason:       p.ToolCall.Title,
		},
	})
	deadline, hasDeadline := ctx.Deadline()
	if err != nil || ctx.Err() != nil || (hasDeadline && !time.Now().Before(deadline)) ||
		res.CancelTurn || (!res.Allowed && reject == "") {
		cancel()
		return
	}
	chosen := reject
	if res.Allowed {
		chosen = once
	}
	reply(map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": chosen}})
}
