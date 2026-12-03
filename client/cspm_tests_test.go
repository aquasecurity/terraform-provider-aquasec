package client

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"
)

func TestGetCspmPlugins_ReadsEveryPageAndPassesSearch(t *testing.T) {
	cli, requests := newCspmTestClient(t, func(req cspmRequest) (int, string) {
		u, err := url.Parse(req.url)
		if err != nil || u.Path != "/v2/tests" {
			t.Errorf("unexpected request %s %s", req.method, req.url)
			return http.StatusNotFound, `{}`
		}
		switch u.Query().Get("page") {
		case "1":
			return http.StatusOK, `{"status":200,"code":0,"data":{"count":3,"totalPages":2,"pagesize":100,"page":1,"tests":[
				{"id":1,"cloud":"aws","query":"bucketVersioning","title":"S3 Bucket Versioning","severity":"low","category_id":7,"category":{"id":7,"name":"S3"},"account_id":null,"custom_id":null,"default":true,"disabled":false},
				{"id":2,"cloud":"aws","query":"bucketLogging","title":"S3 Bucket Logging","account_id":null,"default":true}]}}`
		case "2":
			return http.StatusOK, `{"status":200,"code":0,"data":{"count":3,"totalPages":2,"pagesize":100,"page":2,"tests":[
				{"id":3,"cloud":"aws","query":"customS3Check","title":"Custom S3 check","account_id":5,"custom_id":"S3-001","default":false}]}}`
		}
		t.Errorf("unexpected page in %s", req.url)
		return http.StatusOK, `{"status":200,"code":0,"data":{"tests":[]}}`
	})

	plugins, err := cli.GetCspmPlugins("s3 bucket")
	if err != nil {
		t.Fatalf("list plugins: %v", err)
	}
	if len(plugins) != 3 || len(*requests) != 2 {
		t.Fatalf("expected 3 plugins from 2 requests, got %d plugins from %d requests", len(plugins), len(*requests))
	}
	for i, req := range *requests {
		q, _ := url.Parse(req.url)
		if got := q.Query().Get("search"); got != "s3 bucket" {
			t.Errorf("request %d: expected search %q, got %q", i, "s3 bucket", got)
		}
		if got := q.Query().Get("page"); got != fmt.Sprint(i+1) {
			t.Errorf("request %d: expected page %d, got %s", i, i+1, got)
		}
	}
	if !plugins[0].IsBuiltIn() || plugins[0].CategoryName() != "S3" || plugins[0].CustomId != "" {
		t.Errorf("unexpected built-in plugin %+v", plugins[0])
	}
	if plugins[2].IsBuiltIn() || plugins[2].CustomId != "S3-001" || plugins[2].CategoryName() != "" {
		t.Errorf("unexpected custom plugin %+v", plugins[2])
	}
}

func TestGetCspmPlugins_NoSearchParameterWhenEmpty(t *testing.T) {
	cli, requests := newCspmTestClient(t, func(cspmRequest) (int, string) {
		return http.StatusOK, `{"status":200,"code":0,"data":{"count":0,"totalPages":0,"pagesize":100,"page":1,"tests":[]}}`
	})
	plugins, err := cli.GetCspmPlugins("")
	if err != nil {
		t.Fatalf("list plugins: %v", err)
	}
	if len(plugins) != 0 || len(*requests) != 1 {
		t.Fatalf("expected one request and no plugins, got %d requests, %d plugins", len(*requests), len(plugins))
	}
	q, _ := url.Parse((*requests)[0].url)
	if _, ok := q.Query()["search"]; ok {
		t.Errorf("search must be left out when empty: %s", (*requests)[0].url)
	}
}

func TestGetCspmPlugins_KeepsPagingWhenTotalPagesIsZero(t *testing.T) {
	fullPage := func(page int) string {
		tests := ""
		for i := 0; i < cspmTestsPageSize; i++ {
			if i > 0 {
				tests += ","
			}
			tests += fmt.Sprintf(`{"id":%d,"cloud":"aws","title":"Plugin %d"}`, (page-1)*cspmTestsPageSize+i+1, i)
		}
		return fmt.Sprintf(`{"status":200,"code":0,"data":{"count":0,"totalPages":0,"pagesize":%d,"page":%d,"tests":[%s]}}`, cspmTestsPageSize, page, tests)
	}
	cli, requests := newCspmTestClient(t, func(req cspmRequest) (int, string) {
		u, _ := url.Parse(req.url)
		switch u.Query().Get("page") {
		case "1":
			return http.StatusOK, fullPage(1)
		case "2":
			return http.StatusOK, fullPage(2)
		case "3":
			return http.StatusOK, `{"status":200,"code":0,"data":{"count":0,"totalPages":0,"pagesize":100,"page":3,"tests":[
				{"id":201,"cloud":"aws","title":"Last plugin"}]}}`
		}
		t.Errorf("unexpected page in %s", req.url)
		return http.StatusOK, `{"status":200,"code":0,"data":{"tests":[]}}`
	})

	plugins, err := cli.GetCspmPlugins("")
	if err != nil {
		t.Fatalf("list plugins: %v", err)
	}
	want := 2*cspmTestsPageSize + 1
	if len(plugins) != want || len(*requests) != 3 {
		t.Fatalf("expected %d plugins from 3 requests, got %d plugins from %d requests", want, len(plugins), len(*requests))
	}
	if plugins[want-1].Id != 201 {
		t.Errorf("expected last plugin id 201, got %d", plugins[want-1].Id)
	}
}
