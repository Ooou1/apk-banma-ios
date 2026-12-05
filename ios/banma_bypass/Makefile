# macOS + Theos: make package
# export THEOS=~/theos
TARGET := iphone:clang:latest:13.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = BanmaBypass

BanmaBypass_FILES = BanmaBypass.m
BanmaBypass_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
BanmaBypass_LDFLAGS = -framework Foundation -framework UIKit -framework Security
BanmaBypass_INSTALL_PATH = /Library/MobileSubstrate/DynamicLibraries

include $(THEOS)/makefiles/library.mk

# 产物: .theos/obj/debug/BanmaBypass.dylib  → 拷到 tools/build/ios/BanmaBypass.dylib