TARGET := iphone:clang:latest:13.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = AdGuard

AdGuard_FILES = AdGuardDylib.m
AdGuard_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
AdGuard_LDFLAGS = -framework Foundation -framework UIKit -framework QuartzCore -framework CoreGraphics -framework Security
AdGuard_INSTALL_PATH = /Library/MobileSubstrate/DynamicLibraries

include $(THEOS)/makefiles/library.mk