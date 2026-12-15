package panelapi

import "strconv"

type User struct {
	ID         int    `json:"id"`
	UUID       string `json:"uuid,omitempty"`
	Password   string `json:"password,omitempty"`
	Name       string `json:"name,omitempty"`
	SpeedLimit int    `json:"speed_limit,omitempty"`
	// Resolved per inbound. Negative IDs are local engine identities only.
	BaseID      int    `json:"-"`
	OutboundRef string `json:"-"`
	OutboundID  int64  `json:"-"`
}

func (u User) PanelID() int {
	if u.ID < 0 {
		return u.BaseID
	}
	return u.ID
}
func (u User) Identity() string {
	if u.ID == -1 {
		return "__relay__"
	}
	return strconv.Itoa(u.PanelID())
}

type UserList struct {
	Users []User `json:"users"`
	Data  []User `json:"data,omitempty"`
}

type PushRequest map[int][]int64
