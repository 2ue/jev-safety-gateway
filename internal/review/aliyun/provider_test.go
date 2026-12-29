package aliyun

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"safety-gateway/internal/review"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSignRequestVector(t *testing.T) {
	params, _ := json.Marshal(serviceParameters{Content: "待审核的文字"})
	body := url.Values{
		"Service":           {"query_security_check_pro"},
		"ServiceParameters": {string(params)},
	}.Encode()
	payloadHash := sha256Hex([]byte(body))
	auth := signRequest("TestAccess123", "TestSecret123", "green-cip.cn-beijing.aliyuncs.com",
		"2026-01-02T03:04:05Z", "test-fixture", payloadHash)
	const wantSuffix = "Signature=cb8e7dfdc62469cd800b2776c397e0078fd1f7b35ae60bb651f67f11ec4140e1"
	if !strings.HasSuffix(auth, wantSuffix) {
		t.Fatalf("Authorization = %q, want suffix %q", auth, wantSuffix)
	}
	if !strings.HasPrefix(auth, "ACS3-HMAC-SHA256 Credential=TestAccess123,SignedHeaders=") {
		t.Errorf("Authorization prefix = %q", auth)
	}
}

func TestReviewTextAndImages(t *testing.T) {
	cases := []struct {
		name       string
		service    string
		images     []review.ImageRef
		text       string
		resp       string
		wantRisk   review.RiskLevel
		wantAction review.Action
		wantSkip   int
		wantErr    string
	}{
		{
			name: "block", service: "query_security_check_pro", text: "bad",
			resp:     `{"Code":200,"Data":{"Suggestion":"block","Level":"high","Result":[{"Label":"Violence","Confidence":0.9,"Level":"high"}]}}`,
			wantRisk: review.RiskRisky, wantAction: review.ActionBlock,
		},
		{
			name: "watch", service: "query_security_check_pro", text: "maybe",
			resp:     `{"Code":200,"Data":{"Suggestion":"watch","Level":"medium","Result":[{"Label":"Politics","Confidence":0.6,"Level":"medium"}]}}`,
			wantRisk: review.RiskSuspicious, wantAction: review.ActionObserve,
		},
		{
			name: "pass", service: "query_security_check_pro", text: "ok",
			resp:     `{"Code":200,"Data":{"Suggestion":"pass","Level":"low","Result":[]}}`,
			wantRisk: review.RiskNone, wantAction: review.ActionAllow,
		},
		{
			name: "mask", service: "query_security_check_pro", text: "mask",
			resp:     `{"Code":200,"Data":{"Suggestion":"mask","Level":"high","Result":[]}}`,
			wantRisk: review.RiskRisky, wantAction: review.ActionBlock,
		},
		{
			name: "image service", service: "text_img_security_check", text: "look",
			images: []review.ImageRef{
				{Kind: review.ImageURL, URL: "https://example.com/a.png"},
				{Kind: review.ImageDataURI, MIME: "image/png", Data: "aGVsbG8="},
			},
			resp:     `{"Code":200,"Data":{"Suggestion":"pass","Level":"low","Result":[]}}`,
			wantRisk: review.RiskNone, wantAction: review.ActionAllow, wantSkip: 1,
		},
		{
			name: "text service rejects images", service: "query_security_check_pro", text: "look",
			images:  []review.ImageRef{{Kind: review.ImageURL, URL: "https://example.com/a.png"}},
			wantErr: review.ErrCodeInputUnsupported,
		},
		{
			name: "error code", service: "query_security_check_pro", text: "x",
			resp:    `{"Code":400,"Data":{}}`,
			wantErr: review.ErrCodeBadRequest,
		},
		{
			name: "invalid suggestion", service: "query_security_check_pro", text: "x",
			resp:    `{"Code":200,"Data":{"Suggestion":"weird"}}`,
			wantErr: review.ErrCodeInvalidResponse,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotForm url.Values
			var gotAuth string
			p := &Provider{
				http: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.Host != "green-cip.cn-beijing.aliyuncs.com" {
						t.Errorf("host = %q", r.URL.Host)
					}
					if r.Header.Get("x-acs-action") != "MultiModalGuard" {
						t.Errorf("action = %q", r.Header.Get("x-acs-action"))
					}
					gotAuth = r.Header.Get("Authorization")
					b, _ := io.ReadAll(r.Body)
					gotForm, _ = url.ParseQuery(string(b))
					return &http.Response{
						StatusCode: 200,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(tc.resp)),
					}, nil
				})},
				now:   func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
				nonce: func() string { return "test-fixture" },
			}
			cfg := review.ChannelConfig{
				BaseURL: "https://green-cip.cn-beijing.aliyuncs.com", Model: tc.service,
				AccessKeyID: "TestAccess123", AccessKeySecret: "TestSecret123",
			}
			res, err := p.Review(context.Background(), cfg, review.ReviewRequest{Text: tc.text, Images: tc.images})
			if tc.wantErr != "" {
				if review.ErrorCode(err) != tc.wantErr {
					t.Fatalf("code = %q, want %q (%v)", review.ErrorCode(err), tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("review: %v", err)
			}
			if res.RiskLevel != tc.wantRisk || res.Action != tc.wantAction {
				t.Errorf("got %s/%s, want %s/%s", res.RiskLevel, res.Action, tc.wantRisk, tc.wantAction)
			}
			if res.SkippedImages != tc.wantSkip {
				t.Errorf("skipped images = %d, want %d", res.SkippedImages, tc.wantSkip)
			}
			if gotForm.Get("Service") != tc.service {
				t.Errorf("Service = %q, want %q", gotForm.Get("Service"), tc.service)
			}
			if !strings.HasPrefix(gotAuth, "ACS3-HMAC-SHA256 Credential=TestAccess123,") {
				t.Errorf("Authorization = %q", gotAuth)
			}
			var sp serviceParameters
			if err := json.Unmarshal([]byte(gotForm.Get("ServiceParameters")), &sp); err != nil {
				t.Errorf("ServiceParameters = %q (%v)", gotForm.Get("ServiceParameters"), err)
			}
			if tc.service == "text_img_security_check" && len(sp.ImageURLs) != 1 {
				t.Errorf("imageUrls = %v, want 1 URL", sp.ImageURLs)
			}
		})
	}
}

func TestValidateConfig(t *testing.T) {
	p := &Provider{}
	valid := review.ChannelConfig{Region: "cn-beijing", Model: "query_security_check_pro", AccessKeyID: "abc", AccessKeySecret: "def"}
	if err := p.ValidateConfig(valid); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
	if err := p.ValidateConfig(review.ChannelConfig{Region: "cn-beijing", Model: "m"}); err == nil {
		t.Error("missing credentials accepted")
	}
	if err := p.ValidateConfig(review.ChannelConfig{BaseURL: "http://green-cip.cn-beijing.aliyuncs.com", Model: "m", AccessKeyID: "a", AccessKeySecret: "b"}); err == nil {
		t.Error("http endpoint accepted")
	}
	if err := p.ValidateConfig(review.ChannelConfig{BaseURL: "https://evil.example.com", Model: "m", AccessKeyID: "a", AccessKeySecret: "b"}); err == nil {
		t.Error("non-aliyun endpoint accepted")
	}
}
