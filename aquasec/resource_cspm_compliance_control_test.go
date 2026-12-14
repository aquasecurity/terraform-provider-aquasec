package aquasec

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/aquasecurity/terraform-provider-aquasec/client"
	pkgerrors "github.com/pkg/errors"
)

// fakeCspmControlPluginAPI records plugin mapping calls and fails the ones it is told to.
type fakeCspmControlPluginAPI struct {
	failAdd    map[int]bool
	failRemove map[int]bool
	deleteErr  error
	getErr     error
	calls      []string
	// mapped is the plugins Get reports as mapped to the control.
	mapped []int
	// hideOnFailedRemove drops a plugin from mapped when its unmap fails, as
	// Aqua does for a plugin that was deleted.
	hideOnFailedRemove bool
}

func (f *fakeCspmControlPluginAPI) AddCspmComplianceControlTest(controlId string, testId int) error {
	f.calls = append(f.calls, "add "+controlId+" "+strconv.Itoa(testId))
	if f.failAdd[testId] {
		return errors.New("add failed")
	}
	return nil
}

func (f *fakeCspmControlPluginAPI) RemoveCspmComplianceControlTest(controlId string, testId int) error {
	f.calls = append(f.calls, "remove "+controlId+" "+strconv.Itoa(testId))
	if f.failRemove[testId] {
		if f.hideOnFailedRemove {
			f.mapped = removeInt(f.mapped, testId)
		}
		return errors.New("remove failed")
	}
	return nil
}

func (f *fakeCspmControlPluginAPI) DeleteCspmComplianceControl(id string) error {
	f.calls = append(f.calls, "delete "+id)
	return f.deleteErr
}

func (f *fakeCspmControlPluginAPI) GetCspmComplianceControl(id string) (*client.CspmComplianceControl, error) {
	f.calls = append(f.calls, "get "+id)
	if f.getErr != nil {
		return nil, f.getErr
	}
	tests := make([]client.CspmComplianceTest, 0, len(f.mapped))
	for _, id := range f.mapped {
		tests = append(tests, client.CspmComplianceTest{Id: id})
	}
	return &client.CspmComplianceControl{Id: 7, Tests: tests}, nil
}

func removeInt(ids []int, id int) []int {
	out := []int{}
	for _, v := range ids {
		if v != id {
			out = append(out, v)
		}
	}
	return out
}

// errCspmNotFound is what the client returns for a 404.
var errCspmNotFound = pkgerrors.Wrap(client.ErrCspmComplianceNotFound, "DELETE /v2/controls/7 returned status code: 404")

// errCspmAccessDenied is what the API returns when deleting a control that does not exist.
var errCspmAccessDenied = errors.New("failed DELETE /v2/controls/7. Status: 403, error message: Access denied")

func TestMapNewCspmComplianceControlPlugins_MapsAll(t *testing.T) {
	api := &fakeCspmControlPluginAPI{}
	deleted, err := mapNewCspmComplianceControlPlugins(api, "7", []int{1, 2})
	if err != nil || deleted {
		t.Fatalf("expected success, got deleted=%v err=%v", deleted, err)
	}
	if want := []string{"add 7 1", "add 7 2"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}

func TestMapNewCspmComplianceControlPlugins_DeletesControlWhenMappingFails(t *testing.T) {
	api := &fakeCspmControlPluginAPI{failAdd: map[int]bool{2: true}}
	deleted, err := mapNewCspmComplianceControlPlugins(api, "7", []int{1, 2, 3})
	if err == nil || !deleted {
		t.Fatalf("expected an error and the control deleted, got deleted=%v err=%v", deleted, err)
	}
	if want := []string{"add 7 1", "add 7 2", "delete 7"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
	if !strings.Contains(err.Error(), "plugin 2") || !strings.Contains(err.Error(), "was deleted") {
		t.Errorf("error should name the plugin and say the control was deleted: %v", err)
	}
}

func TestMapNewCspmComplianceControlPlugins_KeepsControlWhenDeleteFails(t *testing.T) {
	api := &fakeCspmControlPluginAPI{failAdd: map[int]bool{1: true}, deleteErr: errors.New("delete failed")}
	deleted, err := mapNewCspmComplianceControlPlugins(api, "7", []int{1})
	if err == nil || deleted {
		t.Fatalf("expected an error and the control kept, got deleted=%v err=%v", deleted, err)
	}
	if !strings.Contains(err.Error(), "add failed") || !strings.Contains(err.Error(), "delete failed") {
		t.Errorf("error should report both failures: %v", err)
	}
	if want := []string{"add 7 1", "delete 7", "get 7"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}

func TestMapNewCspmComplianceControlPlugins_ControlAlreadyGoneCountsAsDeleted(t *testing.T) {
	api := &fakeCspmControlPluginAPI{failAdd: map[int]bool{1: true}, deleteErr: errCspmNotFound}
	deleted, err := mapNewCspmComplianceControlPlugins(api, "7", []int{1})
	if err == nil || !deleted {
		t.Fatalf("expected an error and the control treated as deleted, got deleted=%v err=%v", deleted, err)
	}
}

func TestChangeCspmComplianceControlPlugins_RemovesFirstAndStopsOnFailure(t *testing.T) {
	api := &fakeCspmControlPluginAPI{failRemove: map[int]bool{4: true}}
	err := changeCspmComplianceControlPlugins(api, "7", []int{1}, []int{3, 4, 5})
	if err == nil || !strings.Contains(err.Error(), "unmap plugin 4") {
		t.Fatalf("expected the unmap of plugin 4 to fail, got %v", err)
	}
	if want := []string{"remove 7 3", "remove 7 4"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}

func TestDeleteCspmComplianceControl_AccessDeniedButGoneCountsAsDeleted(t *testing.T) {
	api := &fakeCspmControlPluginAPI{deleteErr: errCspmAccessDenied, getErr: errCspmNotFound}
	if err := deleteCspmComplianceControl(api, "7"); err != nil {
		t.Fatalf("expected a missing control to count as deleted, got %v", err)
	}
	if want := []string{"delete 7", "get 7"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}

func TestDeleteCspmComplianceControl_AccessDeniedOnExistingControlFails(t *testing.T) {
	api := &fakeCspmControlPluginAPI{deleteErr: errCspmAccessDenied}
	if err := deleteCspmComplianceControl(api, "7"); err != errCspmAccessDenied {
		t.Fatalf("expected the delete error, got %v", err)
	}
}

func TestDeleteCspmComplianceControl_NotFoundSkipsRead(t *testing.T) {
	api := &fakeCspmControlPluginAPI{deleteErr: errCspmNotFound}
	if err := deleteCspmComplianceControl(api, "7"); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if want := []string{"delete 7"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}

func TestIsCspmNotFound_IgnoresOther404Text(t *testing.T) {
	err := errors.New("failed PUT https://api/v2/controls/1404. Status: 422, error message: Invalid request")
	if isCspmNotFound(err) {
		t.Fatalf("an error that only mentions 404 must not count as not found")
	}
	if !isCspmNotFound(errCspmNotFound) {
		t.Fatalf("the client's not-found error must count as not found")
	}
}

func TestSyncCspmComplianceControlPlugins_DiffsAgainstLiveControl(t *testing.T) {
	// State had plugins 1 and 2. Plugin 1 was replaced by plugin 9, and Aqua no
	// longer lists the deleted plugin 1, so it must not be unmapped.
	api := &fakeCspmControlPluginAPI{mapped: []int{2, 3}}
	if err := syncCspmComplianceControlPlugins(api, "7", []int{2, 9}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if want := []string{"get 7", "remove 7 3", "add 7 9"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}

func TestSyncCspmComplianceControlPlugins_FailedUnmapOfGonePluginCountsAsDone(t *testing.T) {
	api := &fakeCspmControlPluginAPI{mapped: []int{1}, failRemove: map[int]bool{1: true}, hideOnFailedRemove: true}
	if err := syncCspmComplianceControlPlugins(api, "7", []int{9}); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if want := []string{"get 7", "remove 7 1", "get 7", "add 7 9"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}

func TestSyncCspmComplianceControlPlugins_FailedUnmapOfMappedPluginFails(t *testing.T) {
	api := &fakeCspmControlPluginAPI{mapped: []int{1}, failRemove: map[int]bool{1: true}}
	err := syncCspmComplianceControlPlugins(api, "7", []int{9})
	if err == nil || !strings.Contains(err.Error(), "unmap plugin 1") {
		t.Fatalf("expected the unmap of plugin 1 to fail, got %v", err)
	}
	if want := []string{"get 7", "remove 7 1", "get 7"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}

func TestSyncCspmComplianceControlPlugins_ReadFailureStops(t *testing.T) {
	api := &fakeCspmControlPluginAPI{getErr: errors.New("boom")}
	if err := syncCspmComplianceControlPlugins(api, "7", []int{9}); err == nil {
		t.Fatal("expected an error when the control cannot be read")
	}
	if want := []string{"get 7"}; !reflect.DeepEqual(api.calls, want) {
		t.Fatalf("expected calls %v, got %v", want, api.calls)
	}
}
