package agent

import (
	"context"

	"github.com/sentinel-communications/minirmm-open/internal/agent/containers"
	"github.com/sentinel-communications/minirmm-open/internal/agent/inventory"
	"github.com/sentinel-communications/minirmm-open/internal/agent/jobs"
	"github.com/sentinel-communications/minirmm-open/internal/api"
)

func (a *Agent) containerUpdates() bool {
	return a.cfg.ContainerUpdates == nil || *a.cfg.ContainerUpdates
}

// containersJob updates one Docker Compose project. The server only names
// it; its files and services are the ones this host's containers show.
func (a *Agent) containersJob(ctx context.Context, job api.Job, out *jobs.Output) (string, string) {
	if !a.containerUpdates() {
		return api.JobFailed, "refused: container_updates is off in this host's config"
	}
	err := containers.Update(ctx, job.Params[api.ParamProject], out)
	a.packagesChanged() // whatever happened, say what runs now
	if err != nil {
		return api.JobFailed, err.Error()
	}
	return api.JobDone, "containers updated"
}

func (a *Agent) collectInventory(ctx context.Context) api.Inventory {
	inv := inventory.Collect(ctx)
	if !a.containerUpdates() {
		for i := range inv.Containers {
			if c := &inv.Containers[i]; c.CanUpdate {
				c.CanUpdate, c.WhyNot = false, "turned off in the host's config"
			}
		}
	}
	return inv
}
