package main

import "testing"

func TestMayManageMaintenance(t *testing.T) {
	cases := map[string]bool{"super_admin": true, "admin": true, "operator": false, "viewer": false, "": false}
	for role, want := range cases {
		if got := mayManageMaintenance(role); got != want {
			t.Errorf("mayManageMaintenance(%q) = %v, want %v", role, got, want)
		}
	}
}
