package tcp

import (
	"context"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/3dev/thalesSimulator/model"
	"github.com/3dev/thalesSimulator/service"
)

// instrumentation is the OpenTelemetry instrumentation scope name for the
// tracer and meter; by convention it is the Go package path.
const instrumentation = "github.com/3dev/thalesSimulator/api/tcp"

// Router parses a frame payload, runs the command through the service layer
// and builds the response payload. It also owns the per-command telemetry:
// one server span, a counter and a latency histogram per command.
//
// The API layer talks only to service.CommandService; it never touches
// crypto or LMK code directly.
type Router struct {
	svc       service.CommandService
	headerLen int
	tracer    trace.Tracer
	commands  metric.Int64Counter
	latency   metric.Float64Histogram
}

// NewRouter builds a Router using the global OpenTelemetry providers.
// headerLen is the message header length m that precedes the command code.
//
// The providers are read here, so config.SetupTelemetry must run first or the
// router keeps the no-op providers. Instrument creation errors are logged, not
// returned: telemetry must never stop the HSM from answering commands.
func NewRouter(svc service.CommandService, headerLen int) *Router {
	meter := otel.Meter(instrumentation)
	// Metric names use the "hsm." prefix; the command and error code are
	// attributes rather than part of the name to keep the metric set fixed.
	commands, err := meter.Int64Counter("hsm.commands", metric.WithDescription("Host commands processed"))
	if err != nil {
		slog.Warn("create command counter", "error", err)
	}
	latency, err := meter.Float64Histogram("hsm.command.duration", metric.WithUnit("ms"),
		metric.WithDescription("Host command processing time"))
	if err != nil {
		slog.Warn("create latency histogram", "error", err)
	}
	return &Router{svc: svc, headerLen: headerLen, tracer: otel.Tracer(instrumentation), commands: commands, latency: latency}
}

// Dispatch processes one request payload and returns the response payloads,
// normally one; the print commands add a second, sent after printing. It
// returns nil when the payload is too short to carry a header and command
// code; such frames are dropped.
//
// A dropped frame gets no reply because there is no command code to build a
// response code from, so no well-formed response is possible. The
// connection stays open: the length prefix was valid, so the stream is still
// in sync and later frames can be served.
func (rt *Router) Dispatch(ctx context.Context, payload []byte) [][]byte {
	req, err := ParseRequest(payload, rt.headerLen)
	if err != nil {
		slog.WarnContext(ctx, "dropping malformed frame", "error", err, "length", len(payload))
		return nil
	}
	start := time.Now()
	// Span name "hsm.<code>" (e.g. hsm.A0) keeps one span name per command,
	// which bounds the name cardinality to the command set.
	ctx, span := rt.tracer.Start(ctx, "hsm."+req.Code, trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(attribute.String("hsm.command", req.Code), attribute.Int("hsm.request.size", len(payload))))
	defer span.End()

	resp := rt.svc.Handle(ctx, req.Code, req.Body)
	out := BuildResponses(req, resp)

	attrs := metric.WithAttributes(attribute.String("command", req.Code), attribute.String("error_code", resp.ErrorCode))
	span.SetAttributes(attribute.String("hsm.error_code", resp.ErrorCode))
	// 01 is a normal outcome (verification failed, or an advisory parity
	// warning), not a fault, so only other non-00 codes mark the span as an error.
	if resp.ErrorCode != model.ErrNone && resp.ErrorCode != model.ErrVerification {
		span.SetStatus(codes.Error, "hsm error "+resp.ErrorCode)
	}
	// Nil checks cover instrument creation failures logged in NewRouter.
	if rt.commands != nil {
		rt.commands.Add(ctx, 1, attrs)
	}
	ms := float64(time.Since(start).Microseconds()) / 1000
	if rt.latency != nil {
		rt.latency.Record(ctx, ms, attrs)
	}
	slog.InfoContext(ctx, "command processed", "code", req.Code, "response", model.ResponseCode(req.Code),
		"error_code", resp.ErrorCode, "duration_ms", ms)
	// Only lengths and the header are logged: bodies can hold keys and PIN
	// blocks and must not reach the logs.
	slog.DebugContext(ctx, "command detail", "header", string(req.Header), "body_len", len(req.Body),
		"trailer", req.HasTrailer)
	return out
}
