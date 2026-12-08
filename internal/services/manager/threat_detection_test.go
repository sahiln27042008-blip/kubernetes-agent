package manager

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"aikidoSec.kubernetesAgent/internal/services/logger"
	"aikidoSec.kubernetesAgent/pkg/batchclient"
	"aikidoSec.kubernetesAgent/pkg/models"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

func attachTestLogger(t *testing.T, svc *Service) {
	t.Helper()
	slogLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	bc, err := batchclient.NewBatchClient(slogLogger, batchclient.ClientOptions{
		AgentState:            svc.AgentState,
		Endpoint:              "http://127.0.0.1:0",
		MaxBatch:              10,
		FlushEvery:            time.Hour,
		MaxConcurrentRequests: 1,
	})
	if err != nil {
		t.Fatalf("create test batchclient: %v", err)
	}
	svc.logger = logger.NewService(slogLogger, bc)
}

func TestThreatDetectionHeartbeat_CommitsAgentStateOnlyAfterSyncSucceeds(t *testing.T) {
	ctx := context.Background()
	ruleA := "Read sensitive file untrusted"
	exceptionA := models.ThreatDetectionException{
		ID:        1,
		Name:      "suppress myapp",
		RuleNames: []string{ruleA},
		Conditions: []models.ExceptionCondition{
			{Field: "proc.name", Operator: "=", Value: "myapp"},
		},
	}

	t.Run("retries rules after transient ConfigMap Update error", func(t *testing.T) {
		svc, client := newServiceForHeartbeatTest(t, heartbeatTestSetup{
			chartsEnabled:    true,
			initiallyEnabled: true,
			initialRules:     []string{},
		})
		attachTestLogger(t, svc)

		failUpdate := true
		client.PrependReactor("update", "configmaps", func(action k8stesting.Action) (bool, runtime.Object, error) {
			if failUpdate {
				return true, nil, errors.New("409 conflict updating configmap")
			}
			return false, nil, nil
		})

		td := models.ThreatDetectionHeartbeat{
			Enabled:    true,
			Rules:      ptrOf([]string{ruleA}),
			Exceptions: ptrOf([]models.ThreatDetectionException{}),
		}

		// Attempt #1 fails during ConfigMaps().Update(): AgentState must NOT advance.
		svc.handleThreatDetectionHeartbeat(ctx, td)
		if got := svc.GetEnabledThreatRules(); len(got) != 0 {
			t.Fatalf("expected AgentState enabled rules to stay empty on failed ConfigMap update, got %v", got)
		}
		if daemonSetRestarted(t, client) {
			t.Fatalf("expected DaemonSet not to restart when ConfigMap update failed")
		}

		// Attempt #2 with the exact same heartbeat payload succeeds: retry must execute and commit AgentState.
		failUpdate = false
		svc.handleThreatDetectionHeartbeat(ctx, td)

		if got := svc.GetEnabledThreatRules(); !slices.Equal(got, []string{ruleA}) {
			t.Fatalf("expected AgentState enabled rules to update to [%q] after retry, got %v", ruleA, got)
		}
		if !daemonSetRestarted(t, client) {
			t.Fatalf("expected DaemonSet to restart after retry succeeded")
		}
		if yaml := getCMKey(t, client, "kubernetes-agent-falco-config", rulesOverrideKey); yaml == "" {
			t.Fatalf("expected rules-override.yaml to be written on retry")
		}
	})

	t.Run("retries rules and exceptions after transient DaemonSet restart error", func(t *testing.T) {
		svc, client := newServiceForHeartbeatTest(t, heartbeatTestSetup{
			chartsEnabled:     true,
			initiallyEnabled:  true,
			initialRules:      []string{},
			initialExceptions: []models.ThreatDetectionException{},
		})
		attachTestLogger(t, svc)

		failRestart := true
		client.PrependReactor("update", "daemonsets", func(action k8stesting.Action) (bool, runtime.Object, error) {
			if failRestart {
				return true, nil, errors.New("transient k8s apiserver timeout restarting daemonset")
			}
			return false, nil, nil
		})

		td := models.ThreatDetectionHeartbeat{
			Enabled:    true,
			Rules:      ptrOf([]string{ruleA}),
			Exceptions: ptrOf([]models.ThreatDetectionException{exceptionA}),
		}

		// Attempt #1 fails during DaemonSet restart: neither rules nor exceptions should commit in AgentState.
		svc.handleThreatDetectionHeartbeat(ctx, td)
		if got := svc.GetEnabledThreatRules(); len(got) != 0 {
			t.Fatalf("expected enabled rules to stay empty on failed DaemonSet restart, got %v", got)
		}
		if got := svc.GetThreatDetectionExceptions(); len(got) != 0 {
			t.Fatalf("expected exceptions to stay empty on failed DaemonSet restart, got %v", got)
		}

		// Attempt #2 with the same payload succeeds and commits both in AgentState.
		failRestart = false
		svc.handleThreatDetectionHeartbeat(ctx, td)

		if got := svc.GetEnabledThreatRules(); !slices.Equal(got, []string{ruleA}) {
			t.Fatalf("expected enabled rules [%q] after retry, got %v", ruleA, got)
		}
		if got := svc.GetThreatDetectionExceptions(); !slices.EqualFunc(got, []models.ThreatDetectionException{exceptionA}, models.ThreatDetectionExceptionEqual) {
			t.Fatalf("expected exceptions to commit after retry, got %v", got)
		}
		if !daemonSetRestarted(t, client) {
			t.Fatalf("expected DaemonSet to be restarted on retry")
		}
	})
}
