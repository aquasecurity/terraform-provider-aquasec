package client

import (
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/pkg/errors"
)

// CSPM plugins, built-in and custom, are listed by the CSPM API as "tests":
//
//	GET /v2/tests?page=N&pagesize=N&order=asc&expand=category,disabled[&search=text]
//
// The response is {"data":{"count","totalPages","pagesize","page","tests":[...]}}.
// search is a substring match (SQL LIKE '%search%') across title, description,
// more_info, query and id; it does not match custom_id.

const (
	cspmTestsPath     = "/v2/tests"
	cspmTestsPageSize = 100
)

// CspmPluginSummary is a CSPM plugin as listed by /v2/tests. Its Id is the
// test_id used when mapping plugins to compliance controls.
type CspmPluginSummary struct {
	Id          int    `json:"id"`
	Cloud       string `json:"cloud"`
	Query       string `json:"query"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	CategoryId  int    `json:"category_id"`
	Category    *struct {
		Id   int    `json:"id"`
		Name string `json:"name"`
	} `json:"category"`
	AccountId int    `json:"account_id"`
	CustomId  string `json:"custom_id"`
	Default   bool   `json:"default"`
	Disabled  bool   `json:"disabled"`
}

// IsBuiltIn reports whether the plugin is provided by Aqua. Custom plugins
// belong to an account; built-in plugins have no account_id.
func (p *CspmPluginSummary) IsBuiltIn() bool {
	return p.AccountId == 0
}

// CategoryName returns the plugin's category name, or "" when it was not expanded.
func (p *CspmPluginSummary) CategoryName() string {
	if p.Category == nil {
		return ""
	}
	return p.Category.Name
}

type cspmTestsPage struct {
	Data struct {
		Count      int                 `json:"count"`
		TotalPages int                 `json:"totalPages"`
		Page       int                 `json:"page"`
		Tests      []CspmPluginSummary `json:"tests"`
	} `json:"data"`
}

// GetCspmPlugins lists the CSPM plugins visible to the account, built-in and
// custom, reading every page. search, when not empty, is passed to the API's
// free-text search.
func (cli *Client) GetCspmPlugins(search string) ([]CspmPluginSummary, error) {
	var plugins []CspmPluginSummary
	for page := 1; ; page++ {
		query := url.Values{}
		query.Set("page", fmt.Sprint(page))
		query.Set("pagesize", fmt.Sprint(cspmTestsPageSize))
		query.Set("order", "asc")
		query.Set("expand", "category,disabled")
		if search != "" {
			query.Set("search", search)
		}

		body, err := cli.doCspmComplianceRequest("GET", cspmTestsPath+"?"+query.Encode(), nil, statusOK)
		if err != nil {
			return nil, err
		}
		var result cspmTestsPage
		if err := json.Unmarshal([]byte(body), &result); err != nil {
			return nil, errors.Wrap(err, "failed to unmarshal CSPM plugins")
		}
		plugins = append(plugins, result.Data.Tests...)

		if len(result.Data.Tests) == 0 {
			return plugins, nil
		}
		// totalPages may be 0 when the API does not report it. Then keep
		// reading while pages come back full, and stop at the first short page.
		if result.Data.TotalPages > 0 {
			if page >= result.Data.TotalPages {
				return plugins, nil
			}
		} else if len(result.Data.Tests) < cspmTestsPageSize {
			return plugins, nil
		}
	}
}
