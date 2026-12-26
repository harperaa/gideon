package parser

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBanner_Settings(t *testing.T) {
	for _, test := range []struct {
		name string
		yaml string
		env  string
		want string
	}{
		{"unset", "core: {}", "", ""},
		{"always", "core:\n  banner: always", "", BannerAlways},
		{"variable", "core: {}", "1", BannerNever},
		{"variable wins", "core:\n  banner: always", "true", BannerNever},
		{"false variable", "core:\n  banner: always", "0", BannerAlways},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("GIDEON_NO_BANNER", test.env)
			core, err := readCoreYAML(t, test.yaml)
			require.NoError(t, err)
			assert.Equal(t, test.want, core.Core.Banner)
		})
	}
}

func TestBanner_InvalidVariable(t *testing.T) {
	t.Setenv("GIDEON_NO_BANNER", "maybe")
	_, err := readCoreYAML(t, "core: {}")
	require.ErrorContains(t, err, "GIDEON_NO_BANNER must be a boolean")
}

func TestValidateCore_Banner(t *testing.T) {
	for _, mode := range []string{"", BannerAuto, BannerAlways, BannerNever} {
		config := &GideonCoreConfigurations{}
		config.Core.Banner = mode
		assert.Zero(t, ValidateCore(config, "gideon.yaml").TotalErrors, mode)
	}

	config := &GideonCoreConfigurations{}
	config.Core.Banner = "sometimes"
	result := ValidateCore(config, "gideon.yaml")
	assert.Equal(t, 1, result.TotalErrors)
	assert.True(t, hasIssue(result.Results[0].Issues, LevelError, `banner "sometimes" must be auto, always, or never`))
}
