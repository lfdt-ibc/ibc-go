package cli

import "testing"

func TestGetQueryCmdHasNoDuplicateParamsSubcommand(t *testing.T) {
	cmd := GetQueryCmd()
	count := 0
	for _, sub := range cmd.Commands() {
		if sub.Name() == "params" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 params subcommand, got %d", count)
	}
}
