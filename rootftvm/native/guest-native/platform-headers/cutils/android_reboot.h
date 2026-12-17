















#ifndef __CUTILS_ANDROID_REBOOT_H__
#define __CUTILS_ANDROID_REBOOT_H__


__BEGIN_DECLS


#define ANDROID_RB_RESTART 0xDEAD0001 
#define ANDROID_RB_POWEROFF 0xDEAD0002
#define ANDROID_RB_RESTART2 0xDEAD0003
#define ANDROID_RB_THERMOFF 0xDEAD0004


#define ANDROID_RB_PROPERTY "sys.powerctl"


#define LAST_REBOOT_REASON_FILE "/data/misc/reboot/last_reboot_reason"






int android_reboot(int cmd, int flags, const char *arg);

__END_DECLS

#endif 
