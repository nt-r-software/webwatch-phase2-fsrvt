package memory_test

import (
	"testing"

	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/adapter/memory"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app"
	"github.com/nt-r-software/webwatch-phase2-fsrvt/internal/app/repotest"
)

func TestContract(t *testing.T) {
	repotest.Run(t, func(*testing.T) app.Repository { return memory.New() })
}
