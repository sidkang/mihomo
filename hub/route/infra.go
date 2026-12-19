package route

import (
	"time"

	"github.com/metacubex/mihomo/internal/infra"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

func init() {
	Register(func(r chi.Router) {
		r.Get("/infra/traffic", getInfraTraffic)
	})
}

func getInfraTraffic(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, infra.DefaultTraffic.Snapshot(time.Now()))
}
