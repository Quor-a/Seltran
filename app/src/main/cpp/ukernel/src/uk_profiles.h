/* 自动生成, 请勿手改: python3 tools/gen_profiles.py */
#ifndef UK_PROFILES_H
#define UK_PROFILES_H
static const char *const uk_classes_26[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_26[] = {"treble_split_policy","plat_vendor_sepolicy","hwbinder"};
static const char *const uk_classes_27[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_27[] = {"treble_split_policy","plat_vendor_sepolicy","hwbinder","compat_26.0"};
static const char *const uk_classes_28[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_28[] = {"treble_split_policy","compat_26.0","compat_27.0"};
static const char *const uk_classes_29[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_29[] = {"treble_split_policy","compat_26.0","compat_27.0","compat_28.0","scoped_storage"};
static const char *const uk_classes_30[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore_key"};
static const char *const uk_features_30[] = {"gki_1.0","kmi_freeze","compat_26.0","compat_27.0","compat_28.0","compat_29.0"};
static const char *const uk_classes_31[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_31[] = {"gki_1.0","kmi_freeze","keystore2","compat_26.0","compat_28.0","compat_29.0","compat_30.0"};
static const char *const uk_classes_32[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_32[] = {"gki_1.0","kmi_freeze","keystore2","compat_26.0","compat_28.0","compat_30.0","compat_31.0"};
static const char *const uk_classes_33[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_33[] = {"gki_2.0","kmi_freeze","keystore2","compat_28.0","compat_29.0","compat_30.0","compat_31.0","compat_32.0","33.0_mapping"};
static const char *const uk_classes_34[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_34[] = {"gki_2.0","kmi_freeze","keystore2","compat_28.0","compat_29.0","compat_30.0","compat_31.0","compat_32.0","compat_33.0"};
static const char *const uk_classes_35[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_35[] = {"gki_2.0","kmi_freeze","keystore2","16kb_pages_optional","compat_29.0","compat_30.0","compat_31.0","compat_32.0","compat_33.0","compat_34.0"};
static const char *const uk_classes_36[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key"};
static const char *const uk_features_36[] = {"gki_2.0","kmi_freeze","keystore2","16kb_gki","compat_30.0","compat_31.0","compat_32.0","compat_33.0","compat_34.0","compat_35.0"};
static const char *const uk_classes_37[] = {"file","dir","process","fd","binder","hwservice_manager","service_manager","property_service","keystore2_key","memfd_file"};
static const char *const uk_features_37[] = {"gki_2.0","kmi_freeze","keystore2","16kb_gki","memfd_class","ebpf_kernel_telemetry","ion_removed","compat_31.0","compat_32.0","compat_33.0","compat_34.0","compat_35.0","compat_36.0"};
#include <stdint.h>
typedef struct { int api; const char *rel, *kernel, *branch, *sepolicy;
  int gki, policyvers;
  const char *const *classes; int nclasses;
  const char *const *features; int nfeatures;
} uk_profile;
static const uk_profile uk_profiles[] = {
  {26, "8.0 Oreo", "3.18 / 4.4 / 4.9", "common-android-4.4, common-android-4.9", "26.0", 0, 30, uk_classes_26, 9, uk_features_26, 3},
  {27, "8.1 Oreo MR1", "3.18 / 4.4 / 4.9", "common-android-4.4, common-android-4.9", "27.0", 0, 30, uk_classes_27, 9, uk_features_27, 4},
  {28, "9 Pie", "4.4 / 4.9 / 4.14", "common-android-4.9, common-android-4.14", "28.0", 0, 30, uk_classes_28, 9, uk_features_28, 3},
  {29, "10 Q", "4.9 / 4.14 / 4.19", "common-android-4.14, common-android-4.19", "29.0", 0, 31, uk_classes_29, 9, uk_features_29, 5},
  {30, "11 R", "4.14 / 4.19 / 5.4", "common-android-4.19-stable, common-android11-5.4", "30.0", 1, 31, uk_classes_30, 9, uk_features_30, 6},
  {31, "12 S", "5.4 / 5.10", "common-android12-5.4, common-android12-5.10", "31.0", 1, 32, uk_classes_31, 9, uk_features_31, 7},
  {32, "12L S_V2", "5.4 / 5.10", "common-android12-5.10", "32.0", 1, 32, uk_classes_32, 9, uk_features_32, 7},
  {33, "13 T", "5.10 / 5.15", "common-android13-5.10, common-android13-5.15", "33.0", 1, 32, uk_classes_33, 9, uk_features_33, 9},
  {34, "14 U", "5.15 / 6.1", "common-android14-5.15, common-android14-6.1", "34.0", 1, 33, uk_classes_34, 9, uk_features_34, 9},
  {35, "15 V", "6.1 / 6.6", "common-android14-6.1, common-android15-6.6", "35.0", 1, 33, uk_classes_35, 9, uk_features_35, 10},
  {36, "16 B", "6.12", "common-android16-6.12", "36.0", 1, 33, uk_classes_36, 9, uk_features_36, 10},
  {37, "17", "6.18", "common-android17-6.18", "37.0", 1, 33, uk_classes_37, 10, uk_features_37, 13},
};
static const int uk_nprofiles = (int)(sizeof(uk_profiles)/sizeof(uk_profiles[0]));
static const uk_profile *uk_profile_by_api(int api) {
  int i; for (i = 0; i < uk_nprofiles; i++) if (uk_profiles[i].api == api) return &uk_profiles[i];
  return (const uk_profile *)0;
}
#endif
