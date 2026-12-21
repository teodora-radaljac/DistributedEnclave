################################################################################
#
# Fort netbench — raw TCP / TLS baseline for the Ray XFER workload
#
################################################################################

FORT_NETBENCH_VERSION = main
FORT_NETBENCH_SITE = $(BR2_EXTERNAL_FORT_PATH)/../../fort
FORT_NETBENCH_SITE_METHOD = local
FORT_NETBENCH_GOMOD = github.com/danko-miladinovic/fort/netbench
FORT_NETBENCH_SUBDIR = netbench
FORT_NETBENCH_BIN_NAME = netbench

# Same as fort-client: the local site method skips go-post-process, so vendor
# explicitly (netbench is stdlib-only, so this is a no-op kept for symmetry).
define FORT_NETBENCH_VENDOR_DEPS
	cd $(@D)/$(FORT_NETBENCH_SUBDIR); \
	GO111MODULE=on \
	GOFLAGS= \
	GOROOT="$(HOST_GO_ROOT)" \
	GOPATH="$(HOST_GO_GOPATH)" \
	GOCACHE="$(HOST_GO_TARGET_CACHE)" \
	GOMODCACHE="$(HOST_GO_GOPATH)/pkg/mod" \
	GOPROXY=direct \
	GOTOOLCHAIN=local \
	PATH=$(BR_PATH) \
	$(GO_BIN) mod vendor -modcacherw
endef
FORT_NETBENCH_POST_RSYNC_HOOKS += FORT_NETBENCH_VENDOR_DEPS

define FORT_NETBENCH_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/bin/netbench $(TARGET_DIR)/usr/bin/netbench
endef

$(eval $(golang-package))
