package sms_provider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/utilities"
)

const (
	defaultFarazSMSApiBase = "https://api.farazsms.com"
	farazSMSSimplePath     = "/ws/v1/sms/simple"
	farazSMSPatternPath    = "/ws/v1/sms/pattern"
)

type FarazSMSProvider struct {
	Config  *conf.FarazSMSProviderConfiguration
	APIPath string
}

type farazSMSSimpleRequest struct {
	LineNumber   string   `json:"line_number"`
	Text         string   `json:"text"`
	Recipients   []string `json:"recipients"`
	NumberFormat string   `json:"number_format"`
}

type farazSMSPatternRequest struct {
	Code       string            `json:"code"`
	Attributes map[string]string `json:"attributes"`
	Recipient  string            `json:"recipient"`
	LineNumber string            `json:"line_number"`
}

type FarazSMSResponse struct {
	Meta struct {
		Status  *bool  `json:"status"`
		Message string `json:"message"`
	} `json:"meta"`
	Data struct {
		MessageOutboxIDs []int64 `json:"message_outbox_ids"`
	} `json:"data"`
}

// NewFarazSMSProvider creates an SmsProvider with the Faraz SMS config.
func NewFarazSMSProvider(config conf.FarazSMSProviderConfiguration) (SmsProvider, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}

	return &FarazSMSProvider{
		Config:  &config,
		APIPath: defaultFarazSMSApiBase,
	}, nil
}

func (f *FarazSMSProvider) SendMessage(phone, message, channel, otp string) (string, error) {
	switch channel {
	case SMSProvider:
		if f.Config.PatternCode != "" && otp != "" {
			return f.SendPatternOTP(phone, otp)
		}
		return f.SendSms(phone, message)
	default:
		return "", fmt.Errorf("channel type %q is not supported for Faraz SMS", channel)
	}
}

// SendSms sends an SMS containing the OTP with the Faraz SMS simple endpoint.
func (f *FarazSMSProvider) SendSms(phone string, message string) (string, error) {
	payload := farazSMSSimpleRequest{
		LineNumber:   f.Config.LineNumber,
		Text:         message,
		Recipients:   []string{phone},
		NumberFormat: "english",
	}

	return f.doPost(farazSMSSimplePath, payload)
}

// SendPatternOTP sends an OTP using a registered Faraz SMS pattern template.
func (f *FarazSMSProvider) SendPatternOTP(phone string, otp string) (string, error) {
	paramKey := strings.TrimSpace(f.Config.PatternParam)
	if paramKey == "" {
		paramKey = "code"
	}

	payload := farazSMSPatternRequest{
		Code:       f.Config.PatternCode,
		Attributes: map[string]string{paramKey: otp},
		Recipient:  phone,
		LineNumber: f.Config.LineNumber,
	}

	return f.doPost(farazSMSPatternPath, payload)
}

func (f *FarazSMSProvider) doPost(path string, payload any) (string, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	client := &http.Client{Timeout: defaultTimeout}
	endpoint := strings.TrimRight(f.APIPath, "/") + path
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Api-Key", f.Config.ApiKey)

	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer utilities.SafeClose(res.Body)

	rawBody, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}

	if res.StatusCode < http.StatusOK || res.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("farazsms error: HTTP %d: %s", res.StatusCode, strings.TrimSpace(string(rawBody)))
	}

	resp := &FarazSMSResponse{}
	if len(rawBody) > 0 {
		if derr := json.Unmarshal(rawBody, resp); derr != nil {
			return "", derr
		}
		if resp.Meta.Status != nil && !*resp.Meta.Status {
			return "", fmt.Errorf("farazsms error: %s", resp.Meta.Message)
		}
	}

	messageID := ""
	if len(resp.Data.MessageOutboxIDs) > 0 {
		messageID = strconv.FormatInt(resp.Data.MessageOutboxIDs[0], 10)
	}

	return messageID, nil
}

func (f *FarazSMSProvider) VerifyOTP(phone, token string) error {
	return fmt.Errorf("VerifyOTP is not supported for Faraz SMS")
}
