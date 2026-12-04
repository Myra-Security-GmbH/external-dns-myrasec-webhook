package myrasecprovider

import (
	"context"
	"errors"
	"testing"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"go.uber.org/zap"
)

func pageParams(page, size string) map[string]string {
	return map[string]string{myrasec.ParamPage: page, myrasec.ParamPageSize: size}
}

func newRecordsTestProvider(client *MockMyraSecClient) *MyraSecDNSProvider {
	return &MyraSecDNSProvider{
		apiClient: client,
		logger:    zap.NewNop(),
		owner:     "test-owner",
	}
}

func TestRecordsReadsAllPages(t *testing.T) {
	defer func(size int) { dnsRecordsPageSize = size }(dnsRecordsPageSize)
	dnsRecordsPageSize = 2

	owner := "heritage=external-dns,external-dns/owner=test-owner"
	mockClient := new(MockMyraSecClient)
	mockClient.On("ListDomains", mock.Anything).Return([]myrasec.Domain{{ID: 123, Name: "example.com"}}, nil)
	mockClient.On("ListDNSRecords", 123, pageParams("1", "2")).Return([]myrasec.DNSRecord{
		{Name: "a.example.com", RecordType: "A", Value: "192.0.2.1"},
		{Name: "a.example.com", RecordType: "TXT", Value: owner},
	}, nil).Once()
	mockClient.On("ListDNSRecords", 123, pageParams("2", "2")).Return([]myrasec.DNSRecord{
		{Name: "b.example.com", RecordType: "A", Value: "192.0.2.2"},
		{Name: "b.example.com", RecordType: "TXT", Value: owner},
	}, nil).Once()
	mockClient.On("ListDNSRecords", 123, pageParams("3", "2")).Return([]myrasec.DNSRecord{
		{Name: "c.example.com", RecordType: "TXT", Value: owner},
	}, nil).Once()

	endpoints, err := newRecordsTestProvider(mockClient).Records(context.Background())

	assert.NoError(t, err)
	assert.Len(t, endpoints, 5)
	mockClient.AssertExpectations(t)
}

func TestRecordsReturnsPageError(t *testing.T) {
	defer func(size int) { dnsRecordsPageSize = size }(dnsRecordsPageSize)
	dnsRecordsPageSize = 1

	mockClient := new(MockMyraSecClient)
	mockClient.On("ListDomains", mock.Anything).Return([]myrasec.Domain{{ID: 123, Name: "example.com"}}, nil)
	mockClient.On("ListDNSRecords", 123, pageParams("1", "1")).Return([]myrasec.DNSRecord{
		{Name: "a.example.com", RecordType: "A", Value: "192.0.2.1"},
	}, nil).Once()
	mockClient.On("ListDNSRecords", 123, pageParams("2", "1")).Return([]myrasec.DNSRecord{}, errors.New("API error")).Once()

	_, err := newRecordsTestProvider(mockClient).Records(context.Background())

	assert.Error(t, err)
	mockClient.AssertExpectations(t)
}
