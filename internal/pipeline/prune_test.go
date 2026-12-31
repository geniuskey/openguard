package pipeline

import (
	"reflect"
	"testing"
)

func TestStaleTags(t *testing.T) {
	const a, b, c, d = "aaaaaaaaaaaa-native", "bbbbbbbbbbbb-native", "cccccccccccc-native", "dddddddddddd-native"
	tests := []struct {
		name    string
		tags    []string
		current string
		want    []string
	}{
		{"keeps current and previous", []string{a, b, c, d}, a, []string{c, d}},
		// A build served from cache can carry an old creation date.
		{"current is listed last", []string{a, b, c}, c, []string{b}},
		{"nothing to remove", []string{a, b}, a, nil},
		{"other platforms and formats stay", []string{a, "bbbbbbbbbbbb-linux-arm64", "cccccccccccc-linux-arm64", "dev", "481c1c027f44", "<none>", b}, a, nil},
		{"unknown current format", []string{a, b, c}, "dev", nil},
	}
	for _, tt := range tests {
		if got := staleTags(tt.tags, tt.current, 2); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}
