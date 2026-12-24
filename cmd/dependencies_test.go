package cmd

import (
	"slices"
	"testing"
)

func TestExtractImagesWithChartPath(t *testing.T) {
	manifest := `---
# Source: platform/templates/web.yaml
spec:
  containers:
    - image: quay.io/acme/web:1.0.0
---
# Source: platform/charts/api/charts/db/templates/db.yaml
spec:
  containers:
    - name: db
      image: "postgres:16"
    - image: quay.io/acme/web:1.0.0
`
	want := []chartImage{
		{Image: "quay.io/acme/web:1.0.0", Chart: "platform"},
		{Image: "postgres:16", Chart: "platform/api/db"},
	}
	if got := extractImagesFromManifest([]byte(manifest)); !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
