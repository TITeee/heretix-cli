package checker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TITeee/heretix-cli/inventory"
)

func TestCheckDoesNotFollowRedirects(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	for _, status := range []int{301, 302, 307, 308} {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/login?secret=1", status)
		}))
		inv := &inventory.Inventory{Packages: []inventory.Package{{Name: "a", Version: "1", Ecosystem: "npm"}}}
		result, err := Check(context.Background(), inv, Options{APIURL: api.URL, APIKey: "key"})
		api.Close()
		if err != nil {
			t.Fatal(err)
		}
		if result.Unchecked != 1 || len(result.Errors) != 1 || !strings.Contains(result.Errors[0], "redirect to "+other.URL+",") {
			t.Errorf("%d: unchecked %d, errors %q", status, result.Unchecked, result.Errors)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("the other server got %d requests", n)
	}
}
