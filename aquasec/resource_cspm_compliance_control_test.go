package aquasec

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// fakeCspmControlPluginAPI records plugin mapping calls and fails the ones it is told to.
type fakeCspmControlPluginAPI struct {
	failAdd    map[int]bool
	failRemove map[int]bool
	deleteErr  error
	calls      []string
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
		return errors.New("remove failed")
	}
	return nil
}

func (f *fakeCspmControlPluginAPI) DeleteCspmComplianceControl(id string) error {
	f.calls = append(f.calls, "delete "+id)
	return f.deleteErr
}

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
}

func TestMapNewCspmComplianceControlPlugins_ControlAlreadyGoneCountsAsDeleted(t *testing.T) {
	api := &fakeCspmControlPluginAPI{failAdd: map[int]bool{1: true}, deleteErr: errors.New("status 404")}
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
