package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/pkg/errors"
)

const cspmPluginPath = "/v2/customplugin"

// Plugin is a CSPM custom plugin as served by the /v2/customplugin API.
type Plugin struct {
	ID                int    `json:"id,omitempty"`
	Cloud             string `json:"cloud,omitempty"`
	Title             string `json:"title"`
	Description       string `json:"description"`
	Severity          string `json:"severity,omitempty"`
	RecommendedAction string `json:"recommended_action"`
	// Link is always sent: the API stores an empty link as "no link", which is the
	// only way an update can clear one.
	Link       string `json:"link"`
	MoreInfo   string `json:"more_info"`
	CategoryID int    `json:"category_id,omitempty"`
	// CustomID is left out when empty: the API requires 1-255 characters and has no
	// way to clear it, so the resource replaces the plugin instead.
	CustomID string `json:"custom_id,omitempty"`

	Severities []SeverityOverride `json:"severities,omitempty"`
	ASL        *ASL               `json:"asl,omitempty"`
}

type SeverityOverride struct {
	KeyID     *int   `json:"key_id"`
	AccountID int    `json:"account_id"`
	Severity  string `json:"severity"`
}

type ASL struct {
	Version        *int            `json:"version,omitempty"`
	APIs           []string        `json:"apis"`
	TargetResource string          `json:"targetResource"`
	Conditions     json.RawMessage `json:"conditions"`
	Scope          json.RawMessage `json:"scope,omitempty"`
}

// pluginUpdate is the body of an update. The API rejects id and cloud on update,
// and records severity as an account override rather than on the plugin, so it is
// sent only when it changes.
type pluginUpdate struct {
	Title             string `json:"title"`
	Description       string `json:"description"`
	Severity          string `json:"severity,omitempty"`
	RecommendedAction string `json:"recommended_action"`
	Link              string `json:"link"`
	MoreInfo          string `json:"more_info"`
	CategoryID        int    `json:"category_id,omitempty"`
	CustomID          string `json:"custom_id,omitempty"`
	ASL               *ASL   `json:"asl,omitempty"`
}

// EffectiveSeverity is the account-wide severity: the override that is not scoped to a
// key when there is one, otherwise the plugin's own severity.
func (p *Plugin) EffectiveSeverity() string {
	for _, s := range p.Severities {
		if s.KeyID == nil {
			return s.Severity
		}
	}
	return p.Severity
}

// cspmPluginURL returns the API URL for path under /v2/customplugin. Custom plugins live
// in the CSPM API, which only Aqua SaaS environments reach (the same rule as groups and
// SaaS users).
func (cli *Client) cspmPluginURL(path string) (string, error) {
	if cli.clientType != Saas && cli.clientType != SaasDev {
		return "", fmt.Errorf("CSPM custom plugins are supported only in Aqua SaaS environments")
	}
	return cli.tokenUrl + cspmPluginPath + path, nil
}

// GetPlugin returns the custom plugin with the given ID, or nil when the API has no
// such plugin (deleted, or not an ASL v2 custom plugin of this account).
func (cli *Client) GetPlugin(id int) (*Plugin, error) {
	action := fmt.Sprintf("failed getting CSPM plugin %d", id)
	url, err := cli.cspmPluginURL(fmt.Sprintf("/%d", id))
	if err != nil {
		return nil, err
	}
	if err := cli.limiter.Wait(context.Background()); err != nil {
		return nil, err
	}

	resp, body, errs := cli.gorequest.Clone().Set("Authorization", "Bearer "+cli.token).Get(url).End()
	if errs != nil {
		return nil, errors.Wrap(getMergedError(errs), action)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, nil
	default:
		return nil, cspmAPIError(action, resp.StatusCode, body)
	}

	var result struct {
		Data Plugin `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return nil, errors.Wrap(err, fmt.Sprintf("couldn't unmarshal CSPM plugin %d response. Body: %v", id, body))
	}
	return &result.Data, nil
}

// CreatePlugin creates plugin and returns it with the ID the API assigned.
func (cli *Client) CreatePlugin(plugin Plugin) (*Plugin, error) {
	action := fmt.Sprintf("failed creating CSPM plugin %q", plugin.Title)
	url, err := cli.cspmPluginURL("")
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(plugin)
	if err != nil {
		return nil, err
	}
	if err := cli.limiter.Wait(context.Background()); err != nil {
		return nil, err
	}

	resp, body, errs := cli.gorequest.Clone().Set("Authorization", "Bearer "+cli.token).Post(url).Send(string(payload)).End()
	if errs != nil {
		return nil, errors.Wrap(getMergedError(errs), action)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, cspmAPIError(action, resp.StatusCode, body)
	}

	var result struct {
		Data Plugin `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return nil, errors.Wrap(err, fmt.Sprintf("couldn't unmarshal create CSPM plugin response. Body: %v", body))
	}
	if result.Data.ID == 0 {
		return nil, fmt.Errorf("CSPM plugin created (HTTP %d) but no ID found in response body: %v", resp.StatusCode, body)
	}
	plugin.ID = result.Data.ID
	return &plugin, nil
}

// UpdatePlugin replaces the editable fields of plugin id with those in plugin in a single
// request. Cloud cannot change; plugin.Severity is sent only when it is non-empty.
func (cli *Client) UpdatePlugin(id int, plugin Plugin) error {
	if id == 0 {
		return fmt.Errorf("plugin ID is required for update")
	}
	action := fmt.Sprintf("failed modifying CSPM plugin %d", id)
	url, err := cli.cspmPluginURL(fmt.Sprintf("/%d", id))
	if err != nil {
		return err
	}
	payload, err := json.Marshal(pluginUpdate{
		Title:             plugin.Title,
		Description:       plugin.Description,
		Severity:          plugin.Severity,
		RecommendedAction: plugin.RecommendedAction,
		Link:              plugin.Link,
		MoreInfo:          plugin.MoreInfo,
		CategoryID:        plugin.CategoryID,
		CustomID:          plugin.CustomID,
		ASL:               plugin.ASL,
	})
	if err != nil {
		return err
	}
	if err := cli.limiter.Wait(context.Background()); err != nil {
		return err
	}

	resp, body, errs := cli.gorequest.Clone().Set("Authorization", "Bearer "+cli.token).Put(url).Send(string(payload)).End()
	if errs != nil {
		return errors.Wrap(getMergedError(errs), action)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return cspmAPIError(action, resp.StatusCode, body)
	}
	return nil
}

// DeletePlugin deletes plugin id. A plugin that is already gone counts as deleted.
func (cli *Client) DeletePlugin(id int) error {
	action := fmt.Sprintf("failed deleting CSPM plugin %d", id)
	url, err := cli.cspmPluginURL(fmt.Sprintf("/%d", id))
	if err != nil {
		return err
	}
	if err := cli.limiter.Wait(context.Background()); err != nil {
		return err
	}

	resp, body, errs := cli.gorequest.Clone().Set("Authorization", "Bearer "+cli.token).Delete(url).End()
	if errs != nil {
		return errors.Wrap(getMergedError(errs), action)
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent, http.StatusNotFound:
		return nil
	}
	return cspmAPIError(action, resp.StatusCode, body)
}

// cspmAPIError builds the error for a failed custom plugin request. The API puts a
// generic summary in "message" ("Invalid request") and the actionable detail in
// "errors": plain strings from the controller, or {field, message} objects from request
// validation.
func cspmAPIError(action string, status int, body string) error {
	var response struct {
		Message string            `json:"message"`
		Errors  []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal([]byte(body), &response); err != nil || (response.Message == "" && len(response.Errors) == 0) {
		return fmt.Errorf("%s. Status: %d, Response: %s", action, status, body)
	}

	var details []string
	for _, raw := range response.Errors {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			if text != "" {
				details = append(details, text)
			}
			continue
		}
		var field struct {
			Field   string `json:"field"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &field) == nil && field.Message != "" {
			details = append(details, strings.TrimSpace(strings.TrimPrefix(field.Field, "data.")+" "+field.Message))
			continue
		}
		details = append(details, string(raw))
	}

	msg := fmt.Sprintf("%s. Status: %d, error message: %s", action, status, response.Message)
	if len(details) > 0 {
		msg += ": " + strings.Join(details, "; ")
	}
	return errors.New(msg)
}
