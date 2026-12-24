TARGET := iphone:clang:16.5:15.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = Telegram

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = NoTGUpdate
NoTGUpdate_FILES = Tweak.x
NoTGUpdate_FRAMEWORKS = Foundation UIKit
NoTGUpdate_CFLAGS = -fobjc-arc -Os

include $(THEOS_MAKE_PATH)/tweak.mk
