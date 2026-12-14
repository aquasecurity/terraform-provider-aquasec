package client

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/pkg/errors"
)

// CSPM compliance programs and controls live on the CSPM API (cli.tokenUrl,
// e.g. https://eu-1.api.cloudsploit.com) and are only available in Aqua SaaS.
//
// Endpoints, as used by the Aqua console (success is 200, or 201 on create):
//   - POST   /v2/programs                     {name, description}
//   - GET    /v2/programs?expand=control&global=true
//   - PUT    /v2/programs/{id}                {name, description}
//   - DELETE /v2/programs/{id}
//   - POST   /v2/controls                     {name, description, program_id}
//   - GET    /v2/controls/{id}?expand=test
//   - PUT    /v2/controls/{id}                {name, description}
//   - PUT    /v2/controls/{id}                {action: "adding" | "removing", test_id}
//   - DELETE /v2/controls/{id}
//
// There is no single-program GET in use, so programs are read from the list.

const (
	cspmProgramsPath = "/v2/programs"
	cspmControlsPath = "/v2/controls"
)

// ErrCspmComplianceNotFound is returned when a compliance program or control does not exist.
var ErrCspmComplianceNotFound = errors.New("not found")

// CspmComplianceProgram is a CSPM compliance program (built-in or custom).
type CspmComplianceProgram struct {
	Id          int                     `json:"id"`
	Name        string                  `json:"name"`
	Description string                  `json:"description"`
	Created     string                  `json:"created,omitempty"`
	AccountId   int                     `json:"account_id,omitempty"`
	Free        bool                    `json:"free"`
	Default     bool                    `json:"default"`
	Type        string                  `json:"type,omitempty"`
	Controls    []CspmComplianceControl `json:"controls,omitempty"`
}

// CspmComplianceControl is a control within a CSPM compliance program.
type CspmComplianceControl struct {
	Id          int                  `json:"id"`
	Name        string               `json:"name"`
	Description string               `json:"description"`
	ProgramId   int                  `json:"program_id"`
	Created     string               `json:"created,omitempty"`
	Tests       []CspmComplianceTest `json:"tests,omitempty"`
}

// CspmComplianceTest is a CSPM plugin (called a "test" by the API) mapped to a control.
type CspmComplianceTest struct {
	Id    int    `json:"id"`
	Title string `json:"title,omitempty"`
}

// UnmarshalJSON accepts either a bare test id or an object carrying "id" or
// "test_id": the console has only been seen returning empty test lists.
func (t *CspmComplianceTest) UnmarshalJSON(b []byte) error {
	var id int
	if err := json.Unmarshal(b, &id); err == nil {
		t.Id = id
		return nil
	}
	var obj struct {
		Id     int    `json:"id"`
		TestId int    `json:"test_id"`
		Title  string `json:"title"`
		Name   string `json:"name"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	t.Id = obj.TestId
	if t.Id == 0 {
		t.Id = obj.Id
	}
	t.Title = obj.Title
	if t.Title == "" {
		t.Title = obj.Name
	}
	return nil
}

// TestIds returns the ids of the plugins mapped to the control.
func (c *CspmComplianceControl) TestIds() []int {
	ids := make([]int, 0, len(c.Tests))
	for _, t := range c.Tests {
		ids = append(ids, t.Id)
	}
	return ids
}

type cspmProgramListResponse struct {
	Data []CspmComplianceProgram `json:"data"`
}

type cspmProgramResponse struct {
	Data CspmComplianceProgram `json:"data"`
}

type cspmControlResponse struct {
	Data CspmComplianceControl `json:"data"`
}

// doCspmComplianceRequest sends a request to the CSPM API and returns the body when the
// status is one of okCodes.
func (cli *Client) doCspmComplianceRequest(method, path string, payload interface{}, okCodes ...int) (string, error) {
	if cli.clientType != Saas && cli.clientType != SaasDev {
		return "", fmt.Errorf("CSPM compliance programs and controls are supported only in Aqua SaaS environment")
	}
	if err := cli.limiter.Wait(context.Background()); err != nil {
		return "", err
	}

	url := cli.tokenUrl + path
	request := cli.gorequest.Clone()
	switch method {
	case "GET":
		request = request.Get(url)
	case "POST":
		request = request.Post(url)
	case "PUT":
		request = request.Put(url)
	case "DELETE":
		request = request.Delete(url)
	default:
		return "", fmt.Errorf("unsupported method %s", method)
	}
	request = request.Set("Authorization", fmt.Sprintf(authHeaderFormat, cli.token))
	if payload != nil {
		body, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		request = request.Send(string(body))
	}

	resp, body, errs := request.End()
	if len(errs) > 0 {
		return "", fmt.Errorf("failed %s %s: %v", method, url, errs)
	}
	for _, code := range okCodes {
		if resp.StatusCode == code {
			return body, nil
		}
	}
	if resp.StatusCode == 404 {
		return "", errors.Wrapf(ErrCspmComplianceNotFound, "%s %s returned status code: 404, response: %s", method, url, body)
	}
	return "", cspmAPIError(fmt.Sprintf("failed %s %s", method, url), resp.StatusCode, body)
}

// GetCspmCompliancePrograms lists all compliance programs visible to the
// account, built-in and custom, with their controls.
func (cli *Client) GetCspmCompliancePrograms() ([]CspmComplianceProgram, error) {
	body, err := cli.doCspmComplianceRequest("GET", cspmProgramsPath+"?expand=control&global=true", nil, statusOK)
	if err != nil {
		return nil, err
	}
	var result cspmProgramListResponse
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal CSPM compliance programs")
	}
	return result.Data, nil
}

// GetCspmComplianceProgram returns one compliance program and its controls.
// No single-program GET was observed, so it is found in the program list.
func (cli *Client) GetCspmComplianceProgram(id string) (*CspmComplianceProgram, error) {
	programId, err := strconv.Atoi(id)
	if err != nil {
		return nil, fmt.Errorf("invalid compliance program id %q", id)
	}
	programs, err := cli.GetCspmCompliancePrograms()
	if err != nil {
		return nil, err
	}
	for i := range programs {
		if programs[i].Id == programId {
			return &programs[i], nil
		}
	}
	return nil, errors.Wrapf(ErrCspmComplianceNotFound, "compliance program %s", id)
}

// CreateCspmComplianceProgram creates a custom compliance program and sets its Id.
func (cli *Client) CreateCspmComplianceProgram(program *CspmComplianceProgram) error {
	payload := map[string]interface{}{
		"name":        program.Name,
		"description": program.Description,
	}
	body, err := cli.doCspmComplianceRequest("POST", cspmProgramsPath, payload, statusCreated, statusOK)
	if err != nil {
		return err
	}
	var result cspmProgramResponse
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return errors.Wrap(err, "failed to unmarshal CSPM compliance program response")
	}
	program.Id = result.Data.Id
	program.Created = result.Data.Created
	return nil
}

// UpdateCspmComplianceProgram updates the name and description of a compliance program.
func (cli *Client) UpdateCspmComplianceProgram(id string, program *CspmComplianceProgram) error {
	payload := map[string]interface{}{
		"name":        program.Name,
		"description": program.Description,
	}
	_, err := cli.doCspmComplianceRequest("PUT", fmt.Sprintf("%s/%s", cspmProgramsPath, id), payload, statusOK, statusCreated, statusNoContent)
	return err
}

// DeleteCspmComplianceProgram deletes a custom compliance program.
func (cli *Client) DeleteCspmComplianceProgram(id string) error {
	_, err := cli.doCspmComplianceRequest("DELETE", fmt.Sprintf("%s/%s", cspmProgramsPath, id), nil, statusOK, statusNoContent)
	return err
}

// GetCspmComplianceControl returns a control with its mapped plugins.
func (cli *Client) GetCspmComplianceControl(id string) (*CspmComplianceControl, error) {
	body, err := cli.doCspmComplianceRequest("GET", fmt.Sprintf("%s/%s?expand=test", cspmControlsPath, id), nil, statusOK)
	if err != nil {
		return nil, err
	}
	var result cspmControlResponse
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal CSPM compliance control response")
	}
	if result.Data.Id == 0 {
		return nil, errors.Wrapf(ErrCspmComplianceNotFound, "compliance control %s", id)
	}
	return &result.Data, nil
}

// CreateCspmComplianceControl creates a control in a program and sets its Id.
// Plugins are mapped separately with AddCspmComplianceControlTest.
func (cli *Client) CreateCspmComplianceControl(control *CspmComplianceControl) error {
	payload := map[string]interface{}{
		"name":        control.Name,
		"description": control.Description,
		"program_id":  control.ProgramId,
	}
	body, err := cli.doCspmComplianceRequest("POST", cspmControlsPath, payload, statusCreated, statusOK)
	if err != nil {
		return err
	}
	var result cspmControlResponse
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		return errors.Wrap(err, "failed to unmarshal CSPM compliance control response")
	}
	control.Id = result.Data.Id
	control.Created = result.Data.Created
	return nil
}

// UpdateCspmComplianceControl updates the name and description of a control.
func (cli *Client) UpdateCspmComplianceControl(id string, control *CspmComplianceControl) error {
	payload := map[string]interface{}{
		"name":        control.Name,
		"description": control.Description,
	}
	_, err := cli.doCspmComplianceRequest("PUT", fmt.Sprintf("%s/%s", cspmControlsPath, id), payload, statusOK, statusCreated, statusNoContent)
	return err
}

// AddCspmComplianceControlTest maps a plugin to a control.
func (cli *Client) AddCspmComplianceControlTest(controlId string, testId int) error {
	return cli.changeCspmComplianceControlTest(controlId, testId, "adding")
}

// RemoveCspmComplianceControlTest unmaps a plugin from a control.
func (cli *Client) RemoveCspmComplianceControlTest(controlId string, testId int) error {
	return cli.changeCspmComplianceControlTest(controlId, testId, "removing")
}

func (cli *Client) changeCspmComplianceControlTest(controlId string, testId int, action string) error {
	payload := map[string]interface{}{
		"action":  action,
		"test_id": testId,
	}
	_, err := cli.doCspmComplianceRequest("PUT", fmt.Sprintf("%s/%s", cspmControlsPath, controlId), payload, statusOK, statusCreated, statusNoContent)
	return err
}

// DeleteCspmComplianceControl deletes a control.
func (cli *Client) DeleteCspmComplianceControl(id string) error {
	_, err := cli.doCspmComplianceRequest("DELETE", fmt.Sprintf("%s/%s", cspmControlsPath, id), nil, statusOK, statusNoContent)
	return err
}
