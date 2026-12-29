package web

import (
	"context"
	"math"

	"github.com/justin13888/symbolon/internal/telemetry"
	"github.com/justin13888/symbolon/internal/trail"
)

// historyPage is how many entries the page gets at once.
const historyPage = 100

// History is part of the audit trail.
type History struct {
	Entries []trail.Entry `json:"entries" doc:"Newest first."`
	Before  int64         `json:"before,omitempty" doc:"Asks for the entries before these. Absent if there are none."`
}

// history shows people what happened to their own account, and admins everyone's.
func (s *Server) history(ctx context.Context, in *struct {
	Of     string `query:"of" doc:"The ID of someone else's account, for admins only."`
	All    bool   `query:"all" doc:"Everyone's, and what's about nobody. For admins only."`
	Before int64  `query:"before"`
},
) (*History, error) {
	me, err := s.me(ctx)
	if err != nil {
		return nil, err
	}
	who := me.ID
	if in.Of != "" || in.All {
		if !me.Admin {
			return nil, errAdminsOnly
		}
		who = in.Of
	}
	if in.Before <= 0 {
		in.Before = math.MaxInt64
	}
	found, err := s.Store.History(ctx, who, in.Before, historyPage)
	if err != nil {
		return nil, err
	}
	if (in.Of != "" || in.All) && len(found) > 0 { // whoever read it is in it. An ID that's made up shows nothing, and isn't
		s.Events.Trace(ctx, telemetry.PortalUsed, "purpose", "history", "target", in.Of, "unknown", in.Of != "" && s.unknown(ctx, in.Of))
	}
	out := &History{Entries: orEmpty(found)}
	if len(found) == historyPage {
		out.Before = found[len(found)-1].Number
	}
	for i := range found {
		e := &found[i]
		if !me.Admin && e.By == "" && e.Peer != "" && e.Session == "" {
			e.Client = "" // that's another server's
		}
		signed := e.By == "" && e.Change != ""
		if !me.Admin && (signed || e.By != "" && e.By != me.ID && e.By != "idle" && e.App == "") { // it shows what an admin did, but not from where
			e.By, e.Session, e.Device, e.Passkey, e.Client, e.Agent = "an admin", "", "", "", "", ""
		}
	}
	return out, nil
}
