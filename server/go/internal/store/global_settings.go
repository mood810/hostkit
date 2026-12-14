package store

// Phase 9: fleet-wide settings and server group / environment assignment.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Environments a server can belong to.
var Environments = []string{"production", "staging", "development", "testing"}

// ValidEnvironment reports whether env is a known environment.
func ValidEnvironment(env string) bool {
	for _, e := range Environments {
		if e == env {
			return true
		}
	}
	return false
}

// FleetGroup is a server group with its colour and member count.
type FleetGroup struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Color       string    `json:"color"`
	ServerCount int       `json:"server_count"`
	CreatedAt   time.Time `json:"created_at"`
}

// ServerPlacement is a server's group and environment.
type ServerPlacement struct {
	ServerID    string   `json:"server_id"`
	GroupID     *string  `json:"group_id,omitempty"`
	Environment string   `json:"environment"`
	Role        string   `json:"role"`
	Tags        []string `json:"tags"`
}

// ServerRoles a server can have.
var ServerRoles = []string{"mail", "storage", "database", "application", "api", "web", "worker", "general"}

// ValidRole reports whether role is known.
func ValidRole(role string) bool {
	for _, r := range ServerRoles {
		if r == role {
			return true
		}
	}
	return false
}

// SetServerRole sets the role of a server.
func (s *Store) SetServerRole(ctx context.Context, serverID, role string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `UPDATE servers SET role=$2 WHERE id=$1`, serverID, role))
}

// SetServerTags replaces the tags of a server.
func (s *Store) SetServerTags(ctx context.Context, serverID string, tags []string) error {
	b, _ := json.Marshal(tags)
	return rowsChanged(s.DB.ExecContext(ctx, `UPDATE servers SET tags=$2 WHERE id=$1`, serverID, b))
}

// AddServerTag adds one tag (no duplicates); RemoveServerTag drops one.
func (s *Store) AddServerTag(ctx context.Context, serverID, tag string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `UPDATE servers SET tags = CASE WHEN tags ? $2 THEN tags ELSE tags || to_jsonb($2::text) END WHERE id=$1`, serverID, tag))
}

func (s *Store) RemoveServerTag(ctx context.Context, serverID, tag string) error {
	return rowsChanged(s.DB.ExecContext(ctx, `UPDATE servers SET tags = tags - $2::text WHERE id=$1`, serverID, tag))
}

// GetGlobalSetting returns the JSON value for key.
func (s *Store) GetGlobalSetting(ctx context.Context, key string) (json.RawMessage, error) {
	var v []byte
	err := s.DB.QueryRowContext(ctx, `SELECT value_json FROM global_settings WHERE key=$1`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return json.RawMessage(v), err
}

// SetGlobalSetting stores the JSON value for key.
func (s *Store) SetGlobalSetting(ctx context.Context, key string, val json.RawMessage) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO global_settings(key,value_json,updated_at) VALUES($1,$2,now())
		ON CONFLICT (key) DO UPDATE SET value_json=EXCLUDED.value_json, updated_at=now()`, key, []byte(val))
	return err
}

// ListServerGroups returns groups with colour and member counts (servers whose
// primary group is the group, plus maintenance-targeting members).
func (s *Store) ListServerGroups(ctx context.Context) ([]FleetGroup, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT g.id, g.name, g.description, g.color, g.created_at,
		(SELECT COUNT(DISTINCT x.sid) FROM (
			SELECT id AS sid FROM servers WHERE group_id=g.id
			UNION SELECT server_id FROM server_group_members WHERE group_id=g.id) x)
		FROM server_groups g ORDER BY LOWER(g.name)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FleetGroup{}
	for rows.Next() {
		var g FleetGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.Color, &g.CreatedAt, &g.ServerCount); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ErrDuplicateName is returned when a unique name is already taken.
var ErrDuplicateName = errors.New("name already exists")

// CreateServerGroup creates a group.
func (s *Store) CreateServerGroup(ctx context.Context, name, description, color string) (*FleetGroup, error) {
	if color == "" {
		color = "#3b82f6"
	}
	g := FleetGroup{Name: name, Description: description, Color: color}
	err := s.DB.QueryRowContext(ctx, `INSERT INTO server_groups(id,name,description,color) VALUES(gen_random_uuid(),$1,$2,$3)
		RETURNING id, created_at`, name, description, color).Scan(&g.ID, &g.CreatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "server_groups_name_idx") || strings.Contains(err.Error(), "duplicate key") {
			return nil, ErrDuplicateName
		}
		return nil, err
	}
	return &g, nil
}

// DeleteServerGroup removes a group; servers keep running with no group.
func (s *Store) DeleteServerGroup(ctx context.Context, id string) error {
	r, err := s.DB.ExecContext(ctx, `DELETE FROM server_groups WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// AssignServerGroup sets a server's primary group (nil clears) and environment.
func (s *Store) AssignServerGroup(ctx context.Context, serverID string, groupID *string, environment string) error {
	r, err := s.DB.ExecContext(ctx, `UPDATE servers SET group_id=$2, environment=$3 WHERE id=$1`, serverID, groupID, environment)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListServerPlacements returns every server's group and environment.
func (s *Store) ListServerPlacements(ctx context.Context) ([]ServerPlacement, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, group_id, environment, role, tags FROM servers`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ServerPlacement{}
	for rows.Next() {
		var p ServerPlacement
		var gid sql.NullString
		var tags []byte
		if err := rows.Scan(&p.ServerID, &gid, &p.Environment, &p.Role, &tags); err != nil {
			return nil, err
		}
		p.Tags = []string{}
		_ = json.Unmarshal(tags, &p.Tags)
		if gid.Valid {
			p.GroupID = &gid.String
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
