package tcp

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"

	"github.com/3dev/thalesSimulator/model"
)

// mockService is a testify mock of service.CommandService.
type mockService struct{ mock.Mock }

func (m *mockService) Handle(ctx context.Context, code string, body []byte) model.Response {
	return m.Called(code, string(body)).Get(0).(model.Response)
}

func (m *mockService) Supported(code string) bool { return m.Called(code).Bool(0) }

func TestRouterDispatch(t *testing.T) {
	svc := &mockService{}
	svc.On("Handle", "NC", "").Return(model.Response{ErrorCode: "00", Data: []byte("26860474449124220001-SIM0")})
	svc.On("Handle", "KA", "bad").Return(model.Response{ErrorCode: "15"})
	svc.On("Handle", "MC", "x").Return(model.Response{ErrorCode: "01"})
	svc.On("Handle", "PE", "C").Return(model.Response{ErrorCode: "00", Data: []byte("123"),
		After: &model.Response{ErrorCode: "16"}, AfterCode: "PZ"})
	rt := NewRouter(svc, 4)

	tests := []struct {
		name, in string
		want     [][]byte
	}{
		{"ok", "1234NC", [][]byte{[]byte("1234ND0026860474449124220001-SIM0")}},
		{"error", "ABCDKAbad\x19tr", [][]byte{[]byte("ABCDKB15")}},
		{"verification failure", "0000MCx", [][]byte{[]byte("0000MD01")}},
		{"follow-up response", "0000PEC\x19tr", [][]byte{[]byte("0000PF00123\x19tr"), []byte("0000PZ16")}},
		{"short frame dropped", "12", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, rt.Dispatch(context.Background(), []byte(tc.in)))
		})
	}
	svc.AssertExpectations(t)
}
