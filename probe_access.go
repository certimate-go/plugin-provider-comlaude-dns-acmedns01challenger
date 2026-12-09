package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.comlaude.com/api_login", strings.NewReader((url.Values{"username": {string(access.Username)}, "password": {string(access.Password)}, "api_key": {string(access.ApiKey)}}).Encode()))
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var body struct {
		Data struct {
			Token string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body.Data.Token != "") {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	query, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.comlaude.com/groups/"+url.PathEscape(string(access.GroupId))+"/domains?limit=1&filter%5Bname%5D=", nil)
	if err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	query.Header.Set("Authorization", "Bearer "+body.Data.Token)
	query.Header.Set("Accept", "application/json")
	zones, err := client.Do(query)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer zones.Body.Close()
	if zones.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(zones.StatusCode, "", nil)
	}
	{
		var body struct {
			Value []json.RawMessage `json:"data"`
		}
		if err := json.NewDecoder(io.LimitReader(zones.Body, 1<<20)).Decode(&body); err != nil || !(body.Value != nil) {
			return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
		}
	}
	return accesschecker.Passed(nil)
}
