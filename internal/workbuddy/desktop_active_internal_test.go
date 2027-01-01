package workbuddy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopActiveUIDFromDirInternal(t *testing.T) {
	home := t.TempDir()
	t.Setenv(DesktopHomeEnv, home)
	dir := filepath.Join(home, ".workbuddy-ai", "auth")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"account":{"uid":"active-uid","type":"personal"},"auth":{"accessToken":{"$wbEncrypted":1,"envelope":"secret"}}}`)
	if err := os.WriteFile(filepath.Join(dir, "workbuddy-desktop-ai.info"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := desktopActiveStateFor("workbuddy-ai").UID; got != "active-uid" {
		t.Fatalf("desktopActiveStateFor = %q, want active-uid", got)
	}
}
