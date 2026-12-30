/* uk_devvirt.inc — 设备虚拟化/真机转发实现。GPL-3.0-or-later。
 * 由 ukernel.c 与测试主程序各 include 一次 (同 uk_gpu_host.inc 例)。 */
#include <stdlib.h>
#include <string.h>
#include <math.h>

struct uk_dv {
    uint64_t seed; uint32_t reset_count;
    int mode[UK_DV_NDEV];
    uk_dv_host host; int has_host;
    /* fingerprint */
    uint32_t fp_enrolled_mask; int fp_script[16]; uint32_t fp_script_n, fp_script_pos;
    uint32_t fp_fail_streak; uint64_t fp_token_seq; int fp_busy;
    /* mobile virtual */
    uk_dv_mobile mobile_v; uk_dv_mobile mobile_slot[2]; int airplane; uint32_t mobile_events;
    /* location virtual */
    uk_dv_location loc_v; int loc_v_set; int64_t loc_last_time;
    /* wifi virtual */
    uk_dv_wifi_ap wifi_v[4]; uint32_t wifi_v_n; int wifi_conn; /* index or -1 */
    /* mic virtual phase / audio virtual sink */
    uint64_t mic_frame_pos;
    uint64_t audio_v_frames; uint32_t audio_v_checksum; uint32_t mic_owner; int audio_focus;
    /* DEVICE-HAL phase1 camera/sensor virtual */
    uint64_t camera_v_frames; uint64_t sensor_seq; int64_t sensor_last_time;
    float sensor_v[UK_DV_SENSOR_N][3]; uint32_t sensor_v_mask;
    /* DEVICE-HAL phase2 camera session + sensor enable/batch/calib */
    int32_t camera_open; uint32_t camera_zoom, camera_focus;
    int32_t camera_exposure; uint32_t camera_flash;
    uint64_t camera_preview_frames;
    uint32_t sensor_rate[UK_DV_SENSOR_N];
    uint32_t sensor_enabled_mask, sensor_wakeup_mask;
    float sensor_calib[UK_DV_SENSOR_N][3]; uint32_t sensor_calib_mask;
    uint64_t sensor_samples[UK_DV_SENSOR_N];
    /* DEVICE-HAL phase3 音频协商格式 (槽0=mic 1=audio_out) +
     * 传感器速率协商请求/已协商掩码 */
    uint32_t audio_fmt_rate[2], audio_fmt_ch[2];
    uint32_t sensor_req_rate[UK_DV_SENSOR_N];
    uint32_t sensor_nego_mask;
    /* DEVICE-HAL phase4 相机编码配置/计数 + 预览流状态 */
    int camera_enc_configured; uint32_t camera_enc_format;
    uint32_t camera_enc_quality, camera_enc_bitrate, camera_enc_fps;
    uint64_t camera_enc_frames, camera_enc_bytes;
    int camera_stream_active; uint32_t camera_stream_w, camera_stream_h;
    uint32_t camera_stream_fps; uint64_t camera_stream_frames;
    int64_t camera_stream_last_ts;
    /* DEVICE-HAL phase5 虚拟 JPEG EXIF 元数据 */
    int camera_exif_set; uint32_t camera_exif_orientation;
    uint32_t camera_exif_thumb_w, camera_exif_thumb_h;
    char camera_exif_datetime[20]; uint64_t camera_exif_frames;
    /* DEVICE-HAL phase6 其余 EXIF 标签 (独立面) */
    int camera_exif_ext_set;
    char camera_exif_make[32], camera_exif_model[32];
    char camera_exif_software[32];
    uint32_t camera_exif_exposure_num, camera_exif_exposure_den;
    uint32_t camera_exif_fnumber_num, camera_exif_fnumber_den;
    uint32_t camera_exif_focal_num, camera_exif_focal_den;
    uint32_t camera_exif_iso; int32_t camera_exif_flash;
    int camera_exif_has_gps;
    int32_t camera_exif_gps_lat_e6, camera_exif_gps_lon_e6;
    int32_t camera_exif_gps_alt_mm;
    uint64_t camera_exif_ext_frames;
    /* DEVICE-HAL phase7 EXIF 余标签 (独立面) */
    int camera_exif_ext2_set;
    char camera_exif_dt_original[20];
    char camera_exif_offset_original[8];
    int32_t camera_exif_metering, camera_exif_white_balance;
    int camera_exif_has_gps_time;
    uint32_t camera_exif_gps_hour, camera_exif_gps_minute;
    uint32_t camera_exif_gps_second_num, camera_exif_gps_second_den;
    char camera_exif_gps_date[12];
    char camera_exif_gps_speed_ref;
    uint32_t camera_exif_gps_speed_num, camera_exif_gps_speed_den;
    char camera_exif_gps_direction_ref;
    uint32_t camera_exif_gps_direction_x100;
    uint64_t camera_exif_ext2_frames;
    /* DEVICE-HAL phase8 EXIF 余标签续 (独立面) */
    int camera_exif_ext3_set;
    int32_t camera_exif_exposure_program, camera_exif_sensing;
    int32_t camera_exif_scene_capture;
    char camera_exif_gps_track_ref;
    uint32_t camera_exif_gps_track_x100;
    int camera_exif_has_gps_dest;
    int32_t camera_exif_gps_dest_lat_e6, camera_exif_gps_dest_lon_e6;
    char camera_exif_gps_dest_bearing_ref;
    uint32_t camera_exif_gps_dest_bearing_x100;
    char camera_exif_gps_dest_distance_ref;
    uint32_t camera_exif_gps_dest_distance_num;
    uint32_t camera_exif_gps_dest_distance_den;
    uint64_t camera_exif_ext3_frames;
    /* DEVICE-HAL phase9 EXIF 余标签续二 (独立面) */
    int camera_exif_ext4_set;
    int32_t camera_exif_light_source, camera_exif_custom_rendered;
    int32_t camera_exif_exposure_mode;
    uint32_t camera_exif_dzoom_num, camera_exif_dzoom_den;
    uint32_t camera_exif_focal_35mm;
    int32_t camera_exif_gain_control, camera_exif_contrast;
    int32_t camera_exif_saturation, camera_exif_sharpness;
    int32_t camera_exif_subject_dist_range;
    char camera_exif_gps_map_datum[32];
    char camera_exif_gps_processing[32];
    char camera_exif_gps_area[32];
    int32_t camera_exif_gps_differential;
    uint32_t camera_exif_gps_hpos_num, camera_exif_gps_hpos_den;
    uint64_t camera_exif_ext4_frames;
    /* DEVICE-HAL phase10 EXIF 余标签续三 (独立面) */
    int camera_exif_ext5_set;
    char camera_exif_version[8];
    int32_t camera_exif_components[4];
    char camera_exif_flashpix_version[8];
    int32_t camera_exif_color_space;
    int32_t camera_exif_file_source, camera_exif_scene_type;
    char camera_exif_device_setting[32];
    char camera_exif_image_unique_id[40];
    char camera_exif_camera_owner[32];
    char camera_exif_body_serial[32];
    uint32_t camera_exif_lens_spec_num[4];
    uint32_t camera_exif_lens_spec_den[4];
    char camera_exif_lens_make[32], camera_exif_lens_model[32];
    char camera_exif_lens_serial[32];
    uint64_t camera_exif_ext5_frames;
    /* DEVICE-HAL phase11 EXIF 余标签续四 (独立面) */
    int camera_exif_ext6_set;
    int32_t camera_exif_sensitivity_type;
    uint32_t camera_exif_std_output_sens;
    uint32_t camera_exif_recommended_ei;
    uint32_t camera_exif_iso_speed;
    uint32_t camera_exif_iso_lat_yyy, camera_exif_iso_lat_zzz;
    uint32_t camera_exif_subject_dist_num;
    uint32_t camera_exif_subject_dist_den;
    uint32_t camera_exif_subject_area_count;
    uint32_t camera_exif_subject_area[4];
    uint32_t camera_exif_flash_energy_num;
    uint32_t camera_exif_flash_energy_den;
    uint32_t camera_exif_focal_plane_x_num;
    uint32_t camera_exif_focal_plane_x_den;
    uint32_t camera_exif_focal_plane_y_num;
    uint32_t camera_exif_focal_plane_y_den;
    int32_t camera_exif_focal_plane_unit;
    int32_t camera_exif_composite_image;
    uint64_t camera_exif_ext6_frames;
    /* DEVICE-HAL phase12 EXIF 余标签续五 (独立面) */
    int camera_exif_ext7_set;
    char camera_exif_dt_digitized[20];
    char camera_exif_offset_digitized[8];
    char camera_exif_subsec[16];
    char camera_exif_subsec_original[16];
    char camera_exif_subsec_digitized[16];
    int32_t camera_exif_shutter_num, camera_exif_shutter_den;
    int32_t camera_exif_aperture_num, camera_exif_aperture_den;
    int32_t camera_exif_brightness_num, camera_exif_brightness_den;
    int32_t camera_exif_bias_num, camera_exif_bias_den;
    int32_t camera_exif_max_aperture_num;
    int32_t camera_exif_max_aperture_den;
    uint64_t camera_exif_ext7_frames;
    /* DEVICE-HAL phase13 EXIF 余标签续六 (独立面) */
    int camera_exif_ext8_set;
    char camera_exif_offset_time[8];
    uint8_t camera_exif_maker_note[64];
    uint32_t camera_exif_maker_note_len;
    char camera_exif_user_comment[64];
    char camera_exif_related_sound[16];
    uint32_t camera_exif_source_image_number[2];
    uint32_t camera_exif_gamma_num, camera_exif_gamma_den;
    uint64_t camera_exif_ext8_frames;
    /* DEVICE-HAL phase14 EXIF IFD0 分辨率/色彩面 (独立面) */
    int camera_exif_ext9_set;
    uint32_t camera_exif_xres_num, camera_exif_xres_den;
    uint32_t camera_exif_yres_num, camera_exif_yres_den;
    int32_t camera_exif_resolution_unit;
    char camera_exif_artist[32];
    uint32_t camera_exif_white_point_num[2];
    uint32_t camera_exif_white_point_den[2];
    uint32_t camera_exif_chromaticities_num[6];
    uint32_t camera_exif_chromaticities_den[6];
    uint32_t camera_exif_ycbcr_coeff_num[3];
    uint32_t camera_exif_ycbcr_coeff_den[3];
    int32_t camera_exif_ycbcr_positioning;
    uint32_t camera_exif_ref_bw_num[6];
    uint32_t camera_exif_ref_bw_den[6];
    char camera_exif_copyright[64];
    uint64_t camera_exif_ext9_frames;
    /* DEVICE-HAL phase15 EXIF IFD0 图像结构面 (独立面) */
    int camera_exif_ext10_set;
    uint32_t camera_exif_image_width, camera_exif_image_length;
    uint32_t camera_exif_bits_count;
    uint32_t camera_exif_bits_per_sample[4];
    int32_t camera_exif_compression;
    int32_t camera_exif_photometric;
    int32_t camera_exif_samples_per_pixel;
    int32_t camera_exif_planar_configuration;
    uint32_t camera_exif_ycbcr_subsampling[2];
    uint8_t camera_exif_source_exp_times[64];
    uint32_t camera_exif_source_exp_times_len;
    uint64_t camera_exif_ext10_frames;
    /* DEVICE-HAL phase16 EXIF 双串/字符集面 (独立面) */
    int camera_exif_ext11_set;
    char camera_exif_copyright_photographer[64];
    char camera_exif_copyright_editor[64];
    int32_t camera_exif_user_comment_charset;
    uint8_t camera_exif_user_comment_bytes[64];
    uint32_t camera_exif_user_comment_len;
    uint64_t camera_exif_ext11_frames;
    /* DEVICE-HAL phase17 EXIF 余标准标签面 (独立面) */
    int camera_exif_ext12_set;
    char camera_exif_document_name[64];
    char camera_exif_image_description[64];
    char camera_exif_host_computer[32];
    char camera_exif_spectral_sensitivity[32];
    uint32_t camera_exif_compressed_bits_num;
    uint32_t camera_exif_compressed_bits_den;
    uint32_t camera_exif_subject_location[2];
    uint32_t camera_exif_exposure_index_num;
    uint32_t camera_exif_exposure_index_den;
    uint32_t camera_exif_cfa_repeat_x, camera_exif_cfa_repeat_y;
    uint8_t camera_exif_cfa_pattern[64];
    uint64_t camera_exif_ext12_frames;
    /* DEVICE-HAL phase18 EXIF TIFF-EP/IFD0 余标签面 (独立面) */
    int camera_exif_ext13_set;
    int32_t camera_exif_new_subfile_type;
    int32_t camera_exif_thresholding;
    int32_t camera_exif_fill_order;
    char camera_exif_page_name[64];
    uint32_t camera_exif_page_number[2];
    uint32_t camera_exif_halftone_hints[2];
    uint32_t camera_exif_cfa_repeat_dim[2];
    uint32_t camera_exif_battery_num, camera_exif_battery_den;
    uint8_t camera_exif_intercolor_profile[64];
    uint32_t camera_exif_intercolor_profile_len;
    uint32_t camera_exif_oecf_columns, camera_exif_oecf_rows;
    int32_t camera_exif_oecf_num[16], camera_exif_oecf_den[16];
    uint64_t camera_exif_ext13_frames;
    /* DEVICE-HAL phase19 EXIF TIFF-EP/IFD0 余标签续二面 (独立面) */
    int camera_exif_ext14_set;
    int32_t camera_exif_subfile_type;
    uint32_t camera_exif_cell_width, camera_exif_cell_length;
    uint32_t camera_exif_x_position_num, camera_exif_x_position_den;
    uint32_t camera_exif_y_position_num, camera_exif_y_position_den;
    int32_t camera_exif_gray_response_unit;
    int32_t camera_exif_predictor;
    int32_t camera_exif_ink_set;
    int32_t camera_exif_number_of_inks;
    char camera_exif_target_printer[32];
    uint32_t camera_exif_sfr_columns, camera_exif_sfr_rows;
    char camera_exif_sfr_names[4][16];
    int32_t camera_exif_sfr_num[16], camera_exif_sfr_den[16];
    uint64_t camera_exif_ext14_frames;
    /* DEVICE-HAL phase20 EXIF TIFF-EP/IFD0 余标签续三面 (独立面) */
    int camera_exif_ext15_set;
    uint32_t camera_exif_gray_curve_count;
    uint16_t camera_exif_gray_curve[16];
    uint32_t camera_exif_transfer_count;
    uint16_t camera_exif_transfer_function[768];
    uint32_t camera_exif_colormap_entries;
    uint16_t camera_exif_colormap[192];
    uint32_t camera_exif_sample_format_count;
    uint16_t camera_exif_sample_format[4];
    uint16_t camera_exif_transfer_range[6];
    uint32_t camera_exif_xml_packet_len;
    uint8_t camera_exif_xml_packet[256];
    uint64_t camera_exif_ext15_frames;
    /* DEVICE-HAL phase21 EXIF TIFF 条带/瓷砖余标签面 (独立面) */
    int camera_exif_ext16_set;
    uint32_t camera_exif_rows_per_strip;
    uint32_t camera_exif_min_count, camera_exif_max_count;
    uint16_t camera_exif_min_sample[4], camera_exif_max_sample[4];
    int32_t camera_exif_t4_options, camera_exif_t6_options;
    uint32_t camera_exif_tile_width, camera_exif_tile_length;
    char camera_exif_ink_names[64];
    uint16_t camera_exif_dot_range[2];
    uint32_t camera_exif_extra_count;
    uint16_t camera_exif_extra_samples[4];
    uint64_t camera_exif_ext16_frames;
    /* DEVICE-HAL phase22 EXIF SMin/SMax+JPEG 余标签面 (独立面) */
    int camera_exif_ext17_set;
    uint32_t camera_exif_smin_count, camera_exif_smax_count;
    double camera_exif_smin_sample[4], camera_exif_smax_sample[4];
    int32_t camera_exif_jpeg_proc, camera_exif_jpeg_restart;
    uint32_t camera_exif_predictor_count;
    uint16_t camera_exif_lossless_predictors[4];
    uint32_t camera_exif_point_transform_count;
    uint16_t camera_exif_point_transforms[4];
    int32_t camera_exif_indexed;
    char camera_exif_opi_proxy[64];
    uint64_t camera_exif_ext17_frames;
    /* DEVICE-HAL phase23 EXIF ClipPath 家族面 (独立面) */
    int camera_exif_ext18_set;
    uint8_t camera_exif_clip_path[128];
    uint32_t camera_exif_clip_path_len;
    uint32_t camera_exif_x_clip_units, camera_exif_y_clip_units;
    uint64_t camera_exif_ext18_frames;
    /* DEVICE-HAL phase24 EXIF TIFF/EP 余标签面 (独立面) */
    int camera_exif_ext19_set;
    uint32_t camera_exif_image_number;
    char camera_exif_security_classification;
    char camera_exif_image_history[128];
    uint8_t camera_exif_standard_id[4];
    uint64_t camera_exif_ext19_frames;
};

/* DEVICE-HAL phase7: ext2 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext2_clear_state(uk_dv *d) {
    d->camera_exif_ext2_set = 0;
    d->camera_exif_dt_original[0] = 0;
    d->camera_exif_offset_original[0] = 0;
    d->camera_exif_metering = -1;
    d->camera_exif_white_balance = -1;
    d->camera_exif_has_gps_time = 0;
    d->camera_exif_gps_hour = d->camera_exif_gps_minute = 0;
    d->camera_exif_gps_second_num = d->camera_exif_gps_second_den = 0;
    d->camera_exif_gps_date[0] = 0;
    d->camera_exif_gps_speed_ref = 0;
    d->camera_exif_gps_speed_num = d->camera_exif_gps_speed_den = 0;
    d->camera_exif_gps_direction_ref = 0;
    d->camera_exif_gps_direction_x100 = 0;
    d->camera_exif_ext2_frames = 0;
}
/* DEVICE-HAL phase8: ext3 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext3_clear_state(uk_dv *d) {
    d->camera_exif_ext3_set = 0;
    d->camera_exif_exposure_program = -1;
    d->camera_exif_sensing = -1;
    d->camera_exif_scene_capture = -1;
    d->camera_exif_gps_track_ref = 0;
    d->camera_exif_gps_track_x100 = 0;
    d->camera_exif_has_gps_dest = 0;
    d->camera_exif_gps_dest_lat_e6 = d->camera_exif_gps_dest_lon_e6 = 0;
    d->camera_exif_gps_dest_bearing_ref = 0;
    d->camera_exif_gps_dest_bearing_x100 = 0;
    d->camera_exif_gps_dest_distance_ref = 0;
    d->camera_exif_gps_dest_distance_num = 0;
    d->camera_exif_gps_dest_distance_den = 0;
    d->camera_exif_ext3_frames = 0;
}
/* DEVICE-HAL phase9: ext4 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext4_clear_state(uk_dv *d) {
    d->camera_exif_ext4_set = 0;
    d->camera_exif_light_source = -1;
    d->camera_exif_custom_rendered = -1;
    d->camera_exif_exposure_mode = -1;
    d->camera_exif_dzoom_num = d->camera_exif_dzoom_den = 0;
    d->camera_exif_focal_35mm = 0;
    d->camera_exif_gain_control = -1;
    d->camera_exif_contrast = -1;
    d->camera_exif_saturation = -1;
    d->camera_exif_sharpness = -1;
    d->camera_exif_subject_dist_range = -1;
    d->camera_exif_gps_map_datum[0] = 0;
    d->camera_exif_gps_processing[0] = 0;
    d->camera_exif_gps_area[0] = 0;
    d->camera_exif_gps_differential = -1;
    d->camera_exif_gps_hpos_num = d->camera_exif_gps_hpos_den = 0;
    d->camera_exif_ext4_frames = 0;
}
/* DEVICE-HAL phase10: ext5 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext5_clear_state(uk_dv *d) {
    int i;
    d->camera_exif_ext5_set = 0;
    d->camera_exif_version[0] = 0;
    for (i = 0; i < 4; i++) {
        d->camera_exif_components[i] = -1;
        d->camera_exif_lens_spec_num[i] = 0;
        d->camera_exif_lens_spec_den[i] = 0;
    }
    d->camera_exif_flashpix_version[0] = 0;
    d->camera_exif_color_space = -1;
    d->camera_exif_file_source = -1;
    d->camera_exif_scene_type = -1;
    d->camera_exif_device_setting[0] = 0;
    d->camera_exif_image_unique_id[0] = 0;
    d->camera_exif_camera_owner[0] = 0;
    d->camera_exif_body_serial[0] = 0;
    d->camera_exif_lens_make[0] = 0;
    d->camera_exif_lens_model[0] = 0;
    d->camera_exif_lens_serial[0] = 0;
    d->camera_exif_ext5_frames = 0;
}
/* DEVICE-HAL phase11: ext6 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext6_clear_state(uk_dv *d) {
    int i;
    d->camera_exif_ext6_set = 0;
    d->camera_exif_sensitivity_type = -1;
    d->camera_exif_std_output_sens = 0;
    d->camera_exif_recommended_ei = 0;
    d->camera_exif_iso_speed = 0;
    d->camera_exif_iso_lat_yyy = d->camera_exif_iso_lat_zzz = 0;
    d->camera_exif_subject_dist_num = 0;
    d->camera_exif_subject_dist_den = 0;
    d->camera_exif_subject_area_count = 0;
    for (i = 0; i < 4; i++) d->camera_exif_subject_area[i] = 0;
    d->camera_exif_flash_energy_num = 0;
    d->camera_exif_flash_energy_den = 0;
    d->camera_exif_focal_plane_x_num = 0;
    d->camera_exif_focal_plane_x_den = 0;
    d->camera_exif_focal_plane_y_num = 0;
    d->camera_exif_focal_plane_y_den = 0;
    d->camera_exif_focal_plane_unit = -1;
    d->camera_exif_composite_image = -1;
    d->camera_exif_ext6_frames = 0;
}
/* DEVICE-HAL phase12: ext7 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext7_clear_state(uk_dv *d) {
    d->camera_exif_ext7_set = 0;
    d->camera_exif_dt_digitized[0] = 0;
    d->camera_exif_offset_digitized[0] = 0;
    d->camera_exif_subsec[0] = 0;
    d->camera_exif_subsec_original[0] = 0;
    d->camera_exif_subsec_digitized[0] = 0;
    d->camera_exif_shutter_num = d->camera_exif_shutter_den = 0;
    d->camera_exif_aperture_num = d->camera_exif_aperture_den = 0;
    d->camera_exif_brightness_num = 0;
    d->camera_exif_brightness_den = 0;
    d->camera_exif_bias_num = d->camera_exif_bias_den = 0;
    d->camera_exif_max_aperture_num = 0;
    d->camera_exif_max_aperture_den = 0;
    d->camera_exif_ext7_frames = 0;
}

/* DEVICE-HAL phase13: ext8 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext8_clear_state(uk_dv *d) {
    d->camera_exif_ext8_set = 0;
    d->camera_exif_offset_time[0] = 0;
    memset(d->camera_exif_maker_note, 0,
           sizeof(d->camera_exif_maker_note));
    d->camera_exif_maker_note_len = 0;
    d->camera_exif_user_comment[0] = 0;
    d->camera_exif_related_sound[0] = 0;
    d->camera_exif_source_image_number[0] = 0;
    d->camera_exif_source_image_number[1] = 0;
    d->camera_exif_gamma_num = d->camera_exif_gamma_den = 0;
    d->camera_exif_ext8_frames = 0;
}
/* DEVICE-HAL phase14: ext9 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext9_clear_state(uk_dv *d) {
    int i;
    d->camera_exif_ext9_set = 0;
    d->camera_exif_xres_num = d->camera_exif_xres_den = 0;
    d->camera_exif_yres_num = d->camera_exif_yres_den = 0;
    d->camera_exif_resolution_unit = 0;
    d->camera_exif_artist[0] = 0;
    for (i = 0; i < 2; i++) {
        d->camera_exif_white_point_num[i] = 0;
        d->camera_exif_white_point_den[i] = 0;
    }
    for (i = 0; i < 6; i++) {
        d->camera_exif_chromaticities_num[i] = 0;
        d->camera_exif_chromaticities_den[i] = 0;
        d->camera_exif_ref_bw_num[i] = 0;
        d->camera_exif_ref_bw_den[i] = 0;
    }
    for (i = 0; i < 3; i++) {
        d->camera_exif_ycbcr_coeff_num[i] = 0;
        d->camera_exif_ycbcr_coeff_den[i] = 0;
    }
    d->camera_exif_ycbcr_positioning = 0;
    d->camera_exif_copyright[0] = 0;
    d->camera_exif_ext9_frames = 0;
}
/* DEVICE-HAL phase15: ext10 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext10_clear_state(uk_dv *d) {
    int i;
    d->camera_exif_ext10_set = 0;
    d->camera_exif_image_width = d->camera_exif_image_length = 0;
    d->camera_exif_bits_count = 0;
    for (i = 0; i < 4; i++) d->camera_exif_bits_per_sample[i] = 0;
    d->camera_exif_compression = 0;
    d->camera_exif_photometric = -1;
    d->camera_exif_samples_per_pixel = 0;
    d->camera_exif_planar_configuration = 0;
    d->camera_exif_ycbcr_subsampling[0] = 0;
    d->camera_exif_ycbcr_subsampling[1] = 0;
    memset(d->camera_exif_source_exp_times, 0,
           sizeof(d->camera_exif_source_exp_times));
    d->camera_exif_source_exp_times_len = 0;
    d->camera_exif_ext10_frames = 0;
}
/* DEVICE-HAL phase16: ext11 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext11_clear_state(uk_dv *d) {
    d->camera_exif_ext11_set = 0;
    d->camera_exif_copyright_photographer[0] = 0;
    d->camera_exif_copyright_editor[0] = 0;
    d->camera_exif_user_comment_charset = 0;
    memset(d->camera_exif_user_comment_bytes, 0,
           sizeof(d->camera_exif_user_comment_bytes));
    d->camera_exif_user_comment_len = 0;
    d->camera_exif_ext11_frames = 0;
}
/* DEVICE-HAL phase17: ext12 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext12_clear_state(uk_dv *d) {
    d->camera_exif_ext12_set = 0;
    d->camera_exif_document_name[0] = 0;
    d->camera_exif_image_description[0] = 0;
    d->camera_exif_host_computer[0] = 0;
    d->camera_exif_spectral_sensitivity[0] = 0;
    d->camera_exif_compressed_bits_num = 0;
    d->camera_exif_compressed_bits_den = 0;
    d->camera_exif_subject_location[0] = 0;
    d->camera_exif_subject_location[1] = 0;
    d->camera_exif_exposure_index_num = 0;
    d->camera_exif_exposure_index_den = 0;
    d->camera_exif_cfa_repeat_x = d->camera_exif_cfa_repeat_y = 0;
    memset(d->camera_exif_cfa_pattern, 0,
           sizeof(d->camera_exif_cfa_pattern));
    d->camera_exif_ext12_frames = 0;
}
/* DEVICE-HAL phase18: ext13 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext13_clear_state(uk_dv *d) {
    d->camera_exif_ext13_set = 0;
    d->camera_exif_new_subfile_type = -1;
    d->camera_exif_thresholding = 0;
    d->camera_exif_fill_order = 0;
    d->camera_exif_page_name[0] = 0;
    d->camera_exif_page_number[0] = 0;
    d->camera_exif_page_number[1] = 0;
    d->camera_exif_halftone_hints[0] = 0;
    d->camera_exif_halftone_hints[1] = 0;
    d->camera_exif_cfa_repeat_dim[0] = 0;
    d->camera_exif_cfa_repeat_dim[1] = 0;
    d->camera_exif_battery_num = 0;
    d->camera_exif_battery_den = 0;
    memset(d->camera_exif_intercolor_profile, 0,
           sizeof(d->camera_exif_intercolor_profile));
    d->camera_exif_intercolor_profile_len = 0;
    d->camera_exif_oecf_columns = d->camera_exif_oecf_rows = 0;
    memset(d->camera_exif_oecf_num, 0,
           sizeof(d->camera_exif_oecf_num));
    memset(d->camera_exif_oecf_den, 0,
           sizeof(d->camera_exif_oecf_den));
    d->camera_exif_ext13_frames = 0;
}
/* DEVICE-HAL phase19: ext14 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext14_clear_state(uk_dv *d) {
    d->camera_exif_ext14_set = 0;
    d->camera_exif_subfile_type = 0;
    d->camera_exif_cell_width = d->camera_exif_cell_length = 0;
    d->camera_exif_x_position_num = d->camera_exif_x_position_den = 0;
    d->camera_exif_y_position_num = d->camera_exif_y_position_den = 0;
    d->camera_exif_gray_response_unit = 0;
    d->camera_exif_predictor = 0;
    d->camera_exif_ink_set = 0;
    d->camera_exif_number_of_inks = 0;
    d->camera_exif_target_printer[0] = 0;
    d->camera_exif_sfr_columns = d->camera_exif_sfr_rows = 0;
    memset(d->camera_exif_sfr_names, 0,
           sizeof(d->camera_exif_sfr_names));
    memset(d->camera_exif_sfr_num, 0,
           sizeof(d->camera_exif_sfr_num));
    memset(d->camera_exif_sfr_den, 0,
           sizeof(d->camera_exif_sfr_den));
    d->camera_exif_ext14_frames = 0;
}
/* DEVICE-HAL phase20: ext15 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext15_clear_state(uk_dv *d) {
    d->camera_exif_ext15_set = 0;
    d->camera_exif_gray_curve_count = 0;
    memset(d->camera_exif_gray_curve, 0,
           sizeof(d->camera_exif_gray_curve));
    d->camera_exif_transfer_count = 0;
    memset(d->camera_exif_transfer_function, 0,
           sizeof(d->camera_exif_transfer_function));
    d->camera_exif_colormap_entries = 0;
    memset(d->camera_exif_colormap, 0,
           sizeof(d->camera_exif_colormap));
    d->camera_exif_sample_format_count = 0;
    memset(d->camera_exif_sample_format, 0,
           sizeof(d->camera_exif_sample_format));
    memset(d->camera_exif_transfer_range, 0,
           sizeof(d->camera_exif_transfer_range));
    d->camera_exif_xml_packet_len = 0;
    memset(d->camera_exif_xml_packet, 0,
           sizeof(d->camera_exif_xml_packet));
    d->camera_exif_ext15_frames = 0;
}
/* DEVICE-HAL phase21: ext16 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext16_clear_state(uk_dv *d) {
    d->camera_exif_ext16_set = 0;
    d->camera_exif_rows_per_strip = 0;
    d->camera_exif_min_count = d->camera_exif_max_count = 0;
    memset(d->camera_exif_min_sample, 0,
           sizeof(d->camera_exif_min_sample));
    memset(d->camera_exif_max_sample, 0,
           sizeof(d->camera_exif_max_sample));
    d->camera_exif_t4_options = -1;
    d->camera_exif_t6_options = -1;
    d->camera_exif_tile_width = d->camera_exif_tile_length = 0;
    d->camera_exif_ink_names[0] = 0;
    memset(d->camera_exif_dot_range, 0,
           sizeof(d->camera_exif_dot_range));
    d->camera_exif_extra_count = 0;
    memset(d->camera_exif_extra_samples, 0,
           sizeof(d->camera_exif_extra_samples));
    d->camera_exif_ext16_frames = 0;
}
/* DEVICE-HAL phase22: ext17 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext17_clear_state(uk_dv *d) {
    d->camera_exif_ext17_set = 0;
    d->camera_exif_smin_count = d->camera_exif_smax_count = 0;
    memset(d->camera_exif_smin_sample, 0,
           sizeof(d->camera_exif_smin_sample));
    memset(d->camera_exif_smax_sample, 0,
           sizeof(d->camera_exif_smax_sample));
    d->camera_exif_jpeg_proc = -1;
    d->camera_exif_jpeg_restart = -1;
    d->camera_exif_predictor_count = 0;
    memset(d->camera_exif_lossless_predictors, 0,
           sizeof(d->camera_exif_lossless_predictors));
    d->camera_exif_point_transform_count = 0;
    memset(d->camera_exif_point_transforms, 0,
           sizeof(d->camera_exif_point_transforms));
    d->camera_exif_indexed = -1;
    d->camera_exif_opi_proxy[0] = 0;
    d->camera_exif_ext17_frames = 0;
}
/* DEVICE-HAL phase23: ext18 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext18_clear_state(uk_dv *d) {
    d->camera_exif_ext18_set = 0;
    memset(d->camera_exif_clip_path, 0,
           sizeof(d->camera_exif_clip_path));
    d->camera_exif_clip_path_len = 0;
    d->camera_exif_x_clip_units = d->camera_exif_y_clip_units = 0;
    d->camera_exif_ext18_frames = 0;
}
/* DEVICE-HAL phase24: ext19 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext19_clear_state(uk_dv *d) {
    d->camera_exif_ext19_set = 0;
    d->camera_exif_image_number = 0;
    d->camera_exif_security_classification = 0;
    d->camera_exif_image_history[0] = 0;
    memset(d->camera_exif_standard_id, 0,
           sizeof(d->camera_exif_standard_id));
    d->camera_exif_ext19_frames = 0;
}
/* DEVICE-HAL phase4: 相机会话附属状态单源复位 (open/close/
 * factory_reset 同走; 编码配置与预览流真删不留已配置假象) */
static void uk_dv_camera_session_reset(uk_dv *d) {
    d->camera_zoom = 1000; d->camera_focus = 500;
    d->camera_exposure = 0; d->camera_flash = 0;
    d->camera_preview_frames = 0;
    d->camera_enc_configured = 0; d->camera_enc_format = 0;
    d->camera_enc_quality = 0; d->camera_enc_bitrate = 0;
    d->camera_enc_fps = 0;
    d->camera_enc_frames = 0; d->camera_enc_bytes = 0;
    d->camera_stream_active = 0;
    d->camera_stream_w = 0; d->camera_stream_h = 0;
    d->camera_stream_fps = 0; d->camera_stream_frames = 0;
    d->camera_stream_last_ts = 0;
    /* DEVICE-HAL phase5: EXIF 元数据连带真删 */
    d->camera_exif_set = 0; d->camera_exif_orientation = 0;
    d->camera_exif_thumb_w = 0; d->camera_exif_thumb_h = 0;
    d->camera_exif_datetime[0] = 0; d->camera_exif_frames = 0;
    /* DEVICE-HAL phase6: EXIF 扩展标签连带真删 */
    d->camera_exif_ext_set = 0;
    d->camera_exif_make[0] = 0; d->camera_exif_model[0] = 0;
    d->camera_exif_software[0] = 0;
    d->camera_exif_exposure_num = d->camera_exif_exposure_den = 0;
    d->camera_exif_fnumber_num = d->camera_exif_fnumber_den = 0;
    d->camera_exif_focal_num = d->camera_exif_focal_den = 0;
    d->camera_exif_iso = 0; d->camera_exif_flash = -1;
    d->camera_exif_has_gps = 0;
    d->camera_exif_gps_lat_e6 = d->camera_exif_gps_lon_e6 = 0;
    d->camera_exif_gps_alt_mm = 0; d->camera_exif_ext_frames = 0;
    uk_dv_exif_ext2_clear_state(d); /* DEVICE-HAL phase7 连带真删 */
    uk_dv_exif_ext3_clear_state(d); /* DEVICE-HAL phase8 连带真删 */
    uk_dv_exif_ext4_clear_state(d); /* DEVICE-HAL phase9 连带真删 */
    uk_dv_exif_ext5_clear_state(d); /* DEVICE-HAL phase10 连带真删 */
    uk_dv_exif_ext6_clear_state(d); /* DEVICE-HAL phase11 连带真删 */
    uk_dv_exif_ext7_clear_state(d); /* DEVICE-HAL phase12 连带真删 */
    uk_dv_exif_ext8_clear_state(d); /* DEVICE-HAL phase13 连带真删 */
    uk_dv_exif_ext9_clear_state(d); /* DEVICE-HAL phase14 连带真删 */
    uk_dv_exif_ext10_clear_state(d); /* DEVICE-HAL phase15 连带真删 */
    uk_dv_exif_ext11_clear_state(d); /* DEVICE-HAL phase16 连带真删 */
    uk_dv_exif_ext12_clear_state(d); /* DEVICE-HAL phase17 连带真删 */
    uk_dv_exif_ext13_clear_state(d); /* DEVICE-HAL phase18 连带真删 */
    uk_dv_exif_ext14_clear_state(d); /* DEVICE-HAL phase19 连带真删 */
    uk_dv_exif_ext15_clear_state(d); /* DEVICE-HAL phase20 连带真删 */
    uk_dv_exif_ext16_clear_state(d); /* DEVICE-HAL phase21 连带真删 */
    uk_dv_exif_ext17_clear_state(d); /* DEVICE-HAL phase22 连带真删 */
    uk_dv_exif_ext18_clear_state(d); /* DEVICE-HAL phase23 连带真删 */
    uk_dv_exif_ext19_clear_state(d); /* DEVICE-HAL phase24 连带真删 */
}
/* DEVICE-HAL phase3: 协商格式一致性 (定义在音频段) */
static int uk_dv_audio_fmt_match(uk_dv *d, int dev, uint32_t rate,
                                uint32_t ch);
static uint64_t uk_dv_mix(uint64_t x) {
    x ^= x >> 33; x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33; return x;
}

uk_dv *uk_dv_create(uint64_t seed) {
    uk_dv *d = (uk_dv *)calloc(1, sizeof(*d));
    int i;
    if (!d) return NULL;
    d->seed = seed ? seed : 0x756b65726e656cULL; /* "ukernel" */
    for (i = 0; i < UK_DV_NDEV; i++) d->mode[i] = UK_DV_AUTO;
    d->mode[UK_DV_FINGERPRINT] = UK_DV_VIRTUAL;
    d->mode[UK_DV_IDENTITY] = UK_DV_VIRTUAL; /* 串号恒虚拟, 不泄露宿主 */
    /* 虚拟移动画像默认: SIM ready/4G/数据连通 (确定性) */
    strcpy(d->mobile_v.carrier, "ukernel-mobile");
    strcpy(d->mobile_v.mcc_mnc, "46000");
    d->mobile_v.sim_state = 1; d->mobile_v.signal_dbm = -85;
    d->mobile_v.data_state = 2; d->mobile_v.roaming = 0;
    d->mobile_v.network_type = 3;
    d->mobile_slot[0] = d->mobile_v;
    d->mobile_slot[1] = d->mobile_v; d->mobile_slot[1].sim_state = 0;
    d->mobile_slot[1].signal_dbm = -140; d->mobile_slot[1].data_state = 0;
    d->mobile_slot[1].network_type = 0; d->mobile_slot[1].carrier[0] = 0;
    /* 虚拟 WiFi 默认两 AP */
    d->audio_focus = 1; d->wifi_v_n = 2; d->wifi_conn = -1;
    d->camera_open = -1; d->camera_zoom = 1000; d->camera_focus = 500;
    strcpy(d->wifi_v[0].ssid, "ukernel-wifi");
    strcpy(d->wifi_v[0].bssid, "02:75:6b:00:00:01");
    d->wifi_v[0].rssi_dbm = -50; d->wifi_v[0].freq_mhz = 5180;
    strcpy(d->wifi_v[1].ssid, "ukernel-wifi-2g");
    strcpy(d->wifi_v[1].bssid, "02:75:6b:00:00:02");
    d->wifi_v[1].rssi_dbm = -67; d->wifi_v[1].freq_mhz = 2437;
    return d;
}
void uk_dv_destroy(uk_dv *d) { free(d); }
void uk_dv_set_host(uk_dv *d, const uk_dv_host *h) {
    if (!d) return;
    if (h) { d->host = *h; d->has_host = 1; }
    else { memset(&d->host, 0, sizeof(d->host)); d->has_host = 0; }
}
/* MACHINE-DIRECT phase9/phase10: 设备 HAL 执行证据记账。集成层
 * 登记记账回调入 phase6 单一账本, 未登记无操作。
 * is_real=真档宿主回调真完成才记 passthrough (tier 0),
 * 虚拟档确定性完成记 simulate (tier 4), 不冒充直通;
 * 回调失败/合成静音无服务调用方不记。phase10 扩协商/
 * 配置类回调 (audio_negotiate/camera_count/camera_set_params/
 * camera_encode/sensor_set_rate): 宿主回调真完成且返回值
 * 校验过才记 passthrough, 虚拟确定性完成记 simulate;
 * 无回调 (ENOSYS/count 缺省1/sensor 未协商) 与只记录配置
 * 不调用宿主的 encode_configure 不记。只放行不变。 */
static uk_dv_route_note_fn uk_dv_route_note_cb;
void uk_dv_set_route_note(uk_dv_route_note_fn fn) {
    uk_dv_route_note_cb = fn; /* MACHINE-DIRECT phase9 */
}
static void uk_dv_route_note(int is_real) {
    if (uk_dv_route_note_cb)
        uk_dv_route_note_cb(is_real ? 0 : 4); /* phase9 */
}
int uk_dv_set_mode(uk_dv *d, int dev, int mode) {
    uk_surface_decision("dv_device", "uk_dv_set_mode", NULL);
    uk_channel_arbitrate(UK_CD_DEVICE,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "dv_set_mode", NULL);
    if (!d || dev < 0 || dev >= UK_DV_NDEV ||
        mode < UK_DV_VIRTUAL || mode > UK_DV_AUTO) return -UK_DV_EINVAL;
    if (dev == UK_DV_IDENTITY && mode == UK_DV_REAL)
        return -UK_DV_EINVAL; /* 真串号永不转发, 防泄露 */
    if (dev == UK_DV_FINGERPRINT && mode == UK_DV_REAL &&
        !(d->has_host && d->host.fp_authenticate))
        return -UK_DV_ENOSYS; /* 真指纹未注册: 不冒充 (phase20 注册后可切) */
    d->mode[dev] = mode; return 0;
}
int uk_dv_get_mode(uk_dv *d, int dev) {
    if (!d || dev < 0 || dev >= UK_DV_NDEV) return -UK_DV_EINVAL;
    return d->mode[dev];
}
static int uk_dv_host_has(uk_dv *d, int dev) {
    if (!d->has_host) return 0;
    switch (dev) {
    case UK_DV_MIC: return d->host.mic_read != NULL;
    case UK_DV_LOCATION: return d->host.location_get != NULL;
    case UK_DV_WIFI: return d->host.wifi_scan != NULL || d->host.wifi_info != NULL;
    case UK_DV_AUDIO_OUT: return d->host.audio_write != NULL;
    case UK_DV_MOBILE: return d->host.mobile_get != NULL;
    case UK_DV_FINGERPRINT: return d->host.fp_authenticate != NULL;
    case UK_DV_CAMERA: return d->host.camera_capture != NULL;
    case UK_DV_SENSOR: return d->host.sensor_read != NULL;
    default: return 0;
    }
}
static int uk_dv_perm_for(int dev) {
    switch (dev) {
    case UK_DV_MIC: return 0; case UK_DV_LOCATION: return 1;
    case UK_DV_WIFI: return 2; case UK_DV_MOBILE: return 3;
    case UK_DV_FINGERPRINT: return 4;
    case UK_DV_CAMERA: return 5; case UK_DV_SENSOR: return 6;
    default: return -1;
    }
}
static int uk_dv_real_ready(uk_dv *d, int dev) {
    int p;
    if (!uk_dv_host_has(d, dev)) return -UK_DV_ENODEV;
    p = uk_dv_perm_for(dev);
    if (p >= 0 && d->host.permission && !d->host.permission(d->host.user, p))
        return -UK_DV_EPERM;
    return 1;
}
uint32_t uk_dv_advertised(uk_dv *d) {
    uint32_t m = 0; int dev;
    if (!d) return 0;
    for (dev = 0; dev < UK_DV_NDEV; dev++) {
        m |= UK_DV_CLAIM(dev, 0); /* 虚拟面全实现 */
        if (uk_dv_real_ready(d, dev) == 1) m |= UK_DV_CLAIM(dev, 1);
    }
    return m;
}
int uk_dv_effective(uk_dv *d, int dev) {
    if (!d || dev < 0 || dev >= UK_DV_NDEV) return -UK_DV_EINVAL;
    if (d->mode[dev] == UK_DV_VIRTUAL) return 0;
    if (d->mode[dev] == UK_DV_REAL) return uk_dv_real_ready(d, dev);
    return uk_dv_real_ready(d, dev) == 1 ? 1 : 0; /* AUTO: 有真用真 */
}

/* ---- 1 虚拟指纹 ---- */
int uk_dv_fp_enroll(uk_dv *d, uint32_t id) {
    if (!d || id >= 10) return -UK_DV_EINVAL;
    d->fp_enrolled_mask |= 1u << id; return 0;
}
uint32_t uk_dv_fp_enrolled(uk_dv *d) {
    uint32_t n = 0, m = d ? d->fp_enrolled_mask : 0;
    while (m) { n += m & 1u; m >>= 1; } return n;
}
int uk_dv_fp_script(uk_dv *d, const int *o, uint32_t n) {
    uint32_t i;
    if (!d || !o || n > 16) return -UK_DV_EINVAL;
    for (i = 0; i < n; i++) {
        if (o[i] < UK_FP_SUCCESS || o[i] > UK_FP_CANCEL) return -UK_DV_EINVAL;
        d->fp_script[i] = o[i];
    }
    d->fp_script_n = n; d->fp_script_pos = 0; return 0;
}
int uk_dv_fp_remove(uk_dv *d, uint32_t id) {
    if (!d || id >= 10) return -UK_DV_EINVAL;
    d->fp_enrolled_mask &= ~(1u << id); return 0;
}
int uk_dv_fp_begin(uk_dv *d) {
    if (!d) return -UK_DV_EINVAL;
    if (d->fp_busy) return -UK_DV_EBUSY;
    d->fp_busy = 1; return 0;
}
int uk_dv_fp_cancel(uk_dv *d) {
    if (!d) return -UK_DV_EINVAL;
    if (!d->fp_busy) return -UK_DV_EINVAL; /* 无进行中: 确定性失败 */
    d->fp_busy = 0; return UK_FP_CANCEL; /* 恰一次 */
}
uint32_t uk_dv_fp_export(uk_dv *d) { return d ? d->fp_enrolled_mask : 0; }
int uk_dv_fp_import(uk_dv *d, uint32_t mask) {
    if (!d || mask >> 10) return -UK_DV_EINVAL;
    d->fp_enrolled_mask = mask; return 0;
}
int uk_dv_fp_authenticate(uk_dv *d, uint64_t challenge, uint64_t *tok) {
    int r, e;
    if (!d) return -UK_DV_EINVAL;
    d->fp_busy = 0;
    e = uk_dv_effective(d, UK_DV_FINGERPRINT);
    if (e < 0) return e; /* REAL 无宿主/无权限: 确定性错误不回退虚拟 */
    if (e == 1) { /* phase20 真指纹宿主转发 (BiometricPrompt 面) */
        uint64_t ht = 0;
        r = d->host.fp_authenticate(d->host.user, challenge, &ht);
        if (r < UK_FP_SUCCESS || r > UK_FP_NOT_ENROLLED) return -UK_DV_EIO;
        if (r == UK_FP_SUCCESS && tok) *tok = ht;
        uk_dv_route_note(1); /* phase9 真指纹宿主真完成 */
        return r;
    }
    if (!d->fp_enrolled_mask) return UK_FP_NOT_ENROLLED;
    if (d->fp_fail_streak >= 5) return UK_FP_LOCKOUT;
    r = d->fp_script_pos < d->fp_script_n
        ? d->fp_script[d->fp_script_pos++] : UK_FP_SUCCESS;
    if (r == UK_FP_SUCCESS) {
        d->fp_fail_streak = 0;
        if (tok) *tok = uk_dv_mix(d->seed ^ challenge ^ ++d->fp_token_seq);
    } else if (r == UK_FP_FAIL) d->fp_fail_streak++;
    uk_dv_route_note(0); /* phase9 虚拟指纹真完成 */
    return r;
}

/* ---- 2 虚拟串号 ---- */
static void uk_dv_imei(uint64_t seed, char out[16]) {
    uint64_t x = uk_dv_mix(seed); int i, sum = 0;
    out[0] = '8'; out[1] = '6'; /* TAC 前缀固定段, 其余派生 */
    for (i = 2; i < 14; i++) { x = uk_dv_mix(x); out[i] = (char)('0' + x % 10); }
    for (i = 0; i < 14; i++) {
        int v = out[i] - '0';
        if (i % 2 == 1) { v *= 2; if (v > 9) v -= 9; }
        sum += v;
    }
    out[14] = (char)('0' + (10 - sum % 10) % 10); out[15] = 0;
}
int uk_dv_imei_luhn_ok(const char *s) {
    int i, sum = 0;
    if (!s || strlen(s) != 15) return 0;
    for (i = 0; i < 15; i++) {
        int v;
        if (s[i] < '0' || s[i] > '9') return 0;
        v = s[i] - '0';
        if (i % 2 == 1) { v *= 2; if (v > 9) v -= 9; }
        sum += v;
    }
    return sum % 10 == 0;
}
int uk_dv_identity_get(uk_dv *d, uk_dv_identity *o) {
    uk_surface_decision("dv_device", "uk_dv_identity_get", NULL);
    uk_channel_arbitrate(UK_CD_DEVICE,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "dv_identity_get", NULL);
    uint64_t x; int i;
    static const char hexd[] = "0123456789abcdef";
    if (!d || !o) return -UK_DV_EINVAL;
    memset(o, 0, sizeof(*o));
    uk_dv_imei(d->seed, o->imei);
    uk_dv_imei(d->seed ^ 0x5a5aULL, o->imei2);
    x = uk_dv_mix(d->seed ^ 0x5e71a1ULL);
    strcpy(o->serial, "UK");
    for (i = 0; i < 10; i++) { x = uk_dv_mix(x);
        o->serial[2 + i] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"[x % 34]; }
    o->serial[12] = 0;
    x = uk_dv_mix(d->seed ^ 0xa1dULL);
    for (i = 0; i < 16; i++) { x = uk_dv_mix(x); o->android_id[i] = hexd[x & 15]; }
    o->android_id[16] = 0;
    strcpy(o->brand, "ukernel"); strcpy(o->model, "ukernel-arm64");
    /* build fingerprint 与 serial/model 同源一致 */
    snprintf(o->build_fingerprint, sizeof(o->build_fingerprint),
             "ukernel/ukernel-arm64/ukernel:17/UK17.0/%s:user/release-keys",
             o->serial);
    return 0;
}

int uk_dv_identity_view(uk_dv *d, int face, int perm_ok, char *out, size_t cap) {
    uk_dv_identity id;
    if (!d || !out || cap < 16 || face < 0 || face > 2) return -UK_DV_EINVAL;
    if (!perm_ok) { out[0] = 0; return 0; }
    uk_dv_identity_get(d, &id);
    strcpy(out, id.imei); (void)face; /* 三面同源同值 */
    return 0;
}
int uk_dv_factory_reset(uk_dv *d) {
    if (!d) return -UK_DV_EINVAL;
    d->seed = uk_dv_mix(d->seed ^ 0xfa7707ULL ^ ++d->reset_count);
    d->fp_enrolled_mask = 0; d->fp_fail_streak = 0; d->wifi_conn = -1;
    d->sensor_v_mask = 0; /* DEVICE-HAL phase1: 覆盖值随重置真删 */
    memset(d->sensor_v, 0, sizeof(d->sensor_v));
    /* DEVICE-HAL phase2: 会话/启用/校准随重置真删并复位 */
    d->camera_open = -1;
    uk_dv_camera_session_reset(d); /* phase4: 编码/流连带真删 */
    d->sensor_enabled_mask = 0; d->sensor_wakeup_mask = 0;
    d->sensor_calib_mask = 0;
    memset(d->sensor_rate, 0, sizeof(d->sensor_rate));
    memset(d->sensor_calib, 0, sizeof(d->sensor_calib));
    /* DEVICE-HAL phase3: 音频/传感器协商随重置真删 */
    memset(d->audio_fmt_rate, 0, sizeof(d->audio_fmt_rate));
    memset(d->audio_fmt_ch, 0, sizeof(d->audio_fmt_ch));
    memset(d->sensor_req_rate, 0, sizeof(d->sensor_req_rate));
    d->sensor_nego_mask = 0;
    return 0;
}
uint32_t uk_dv_reset_count(uk_dv *d) { return d ? d->reset_count : 0; }

/* ---- 3/10 移动网络 ---- */
int uk_dv_signal_level(int dbm) {
    if (dbm >= -85) return 4; if (dbm >= -95) return 3;
    if (dbm >= -105) return 2; if (dbm >= -115) return 1; return 0;
}
int uk_dv_mobile_set_virtual(uk_dv *d, const uk_dv_mobile *m) {
    if (!d || !m) return -UK_DV_EINVAL;
    d->mobile_v = *m; return 0;
}
int uk_dv_mobile_consistent(const uk_dv_mobile *m) {
    if (!m) return 0;
    if (m->sim_state != 1) /* 未插/锁定: 无信号无数据无制式 */
        return m->data_state == 0 && m->network_type == 0 &&
               uk_dv_signal_level(m->signal_dbm) == 0;
    if (m->data_state == 2 && m->network_type == 0) return 0;
    if (m->network_type > 0 && uk_dv_signal_level(m->signal_dbm) == 0 &&
        m->signal_dbm < -140) return 0; /* 满格无服务类矛盾 */
    return 1;
}
int uk_dv_mobile_set_airplane(uk_dv *d, int on) {
    if (!d) return -UK_DV_EINVAL;
    on = !!on;
    if (d->airplane != on) { d->airplane = on; d->mobile_events++; }
    return 0;
}
uint32_t uk_dv_mobile_events(uk_dv *d) { return d ? d->mobile_events : 0; }
int uk_dv_mobile_set_slot(uk_dv *d, int slot, const uk_dv_mobile *m) {
    if (!d || !m || slot < 0 || slot > 1) return -UK_DV_EINVAL;
    if (!uk_dv_mobile_consistent(m)) return -UK_DV_EINVAL;
    d->mobile_slot[slot] = *m; d->mobile_events++;
    if (slot == 0) d->mobile_v = *m;
    return 0;
}
int uk_dv_mobile_get(uk_dv *d, uk_dv_mobile *o, int *is_real) {
    int e;
    if (!d || !o) return -UK_DV_EINVAL;
    /* batch-205: 宿主有真移动但权限撤销 -> 确定性无服务, 不回退虚拟冒充 */
    if (d->mode[UK_DV_MOBILE] != UK_DV_VIRTUAL &&
        uk_dv_host_has(d, UK_DV_MOBILE) &&
        d->host.permission && !d->host.permission(d->host.user, 3)) {
        memset(o, 0, sizeof(*o)); o->sim_state = 1; o->signal_dbm = -140;
        if (is_real) *is_real = 1;
        return 0;
    }
    e = uk_dv_effective(d, UK_DV_MOBILE);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        int r = d->host.mobile_get(d->host.user, o);
        if (r >= 0) uk_dv_route_note(1); /* phase9 真移动宿主真完成 */
        return r;
    }
    *o = d->mobile_v;
    if (d->airplane) { o->signal_dbm = -140; o->data_state = 0;
                       o->network_type = 0; }
    uk_dv_route_note(0); /* phase9 虚拟移动真完成 */
    return 0;
}
int uk_dv_mobile_get_slot(uk_dv *d, int slot, uk_dv_mobile *o, int *is_real) {
    if (!d || !o || slot < 0 || slot > 1) return -UK_DV_EINVAL;
    if (slot == 0) return uk_dv_mobile_get(d, o, is_real);
    if (is_real) *is_real = 0; /* 副卡虚拟面明示 */
    *o = d->mobile_slot[1];
    if (d->airplane) { o->signal_dbm = -140; o->data_state = 0;
                       o->network_type = 0; }
    uk_dv_route_note(0); /* phase9 副卡虚拟真完成 */
    return 0;
}

/* ---- 4 子进程解除 ---- */
int uk_dv_child_admit(uint32_t cur) {
    return cur < UK_DV_MAX_PROCS ? 0 : -11; /* -EAGAIN */
}

/* ---- 5 麦克风 ---- */
int uk_dv_mic_read(uk_dv *d, int16_t *pcm, uint32_t frames,
                   uint32_t rate, uint32_t ch, int *is_real) {
    int e; uint32_t i, c;
    if (!d || !pcm || !frames || !uk_dv_audio_format_ok(rate, ch) ||
        !uk_dv_audio_fmt_match(d, UK_DV_MIC, rate, ch))
        return -UK_DV_EINVAL; /* phase3: 与协商格式不一致响亮拒 */
    if (d->mode[UK_DV_MIC] != UK_DV_VIRTUAL && uk_dv_host_has(d, UK_DV_MIC) &&
        d->host.permission && !d->host.permission(d->host.user, 0) &&
        d->mic_owner) { /* 录音中途撤销: 静音帧 (batch-207) */
        memset(pcm, 0, frames * ch * sizeof(int16_t));
        if (is_real) *is_real = 1;
        return (int)frames;
    }
    e = uk_dv_effective(d, UK_DV_MIC);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        int r = d->host.mic_read(d->host.user, pcm, frames, rate, ch);
        if (r > 0) uk_dv_route_note(1); /* phase9 真麦宿主真完成 */
        return r;
    }
    for (i = 0; i < frames; i++) { /* 440Hz 确定性正弦 */
        double t = (double)(d->mic_frame_pos + i) / (double)rate;
        int16_t v = (int16_t)(12000.0 * sin(6.283185307179586 * 440.0 * t));
        for (c = 0; c < ch; c++) pcm[i * ch + c] = v;
    }
    d->mic_frame_pos += frames;
    uk_dv_route_note(0); /* phase9 虚拟麦真完成 */
    return (int)frames;
}

/* ---- 6 定位 ---- */
int uk_dv_location_set_virtual(uk_dv *d, const uk_dv_location *l) {
    if (!d || !l || l->lat < -90 || l->lat > 90 ||
        l->lon < -180 || l->lon > 180 || l->accuracy_m < 0)
        return -UK_DV_EINVAL;
    d->loc_v = *l; d->loc_v_set = 1; return 0;
}
int uk_dv_location_get(uk_dv *d, uk_dv_location *o, int *is_real) {
    int e, r;
    if (!d || !o) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_LOCATION);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        r = d->host.location_get(d->host.user, o);
        if (r == 0 && (o->lat < -90 || o->lat > 90 ||
                       o->lon < -180 || o->lon > 180))
            return -UK_DV_EIO; /* 宿主给坏坐标大声失败不转发 */
        if (r == 0) uk_dv_route_note(1); /* phase9 真定位宿主真完成 */
        return r;
    }
    if (!d->loc_v_set) { /* 默认虚拟坐标 (确定性, 非真机) */
        o->lat = 31.2304; o->lon = 121.4737; o->accuracy_m = 10.0f;
        o->time_ms = 0; o->provider = 0;
        uk_dv_route_note(0); /* phase9 虚拟定位真完成 */
        return 0;
    }
    *o = d->loc_v;
    uk_dv_route_note(0); /* phase9 虚拟定位真完成 */
    return 0;
}

/* ---- 7/8 WiFi ---- */
int uk_dv_wifi_scan(uk_dv *d, uk_dv_wifi_ap *aps, uint32_t cap, int *is_real) {
    int e; uint32_t i, n;
    if (!d || !aps || !cap) return -UK_DV_EINVAL;
    /* batch-209: 宿主有真WiFi但权限撤销 -> 确定性错误, 不回退虚拟冒充 */
    if (d->mode[UK_DV_WIFI] != UK_DV_VIRTUAL && uk_dv_host_has(d, UK_DV_WIFI) &&
        d->host.permission && !d->host.permission(d->host.user, 2))
        return -UK_DV_EPERM;
    e = uk_dv_effective(d, UK_DV_WIFI);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        int r;
        if (!d->host.wifi_scan) return -UK_DV_ENODEV;
        r = d->host.wifi_scan(d->host.user, aps, cap);
        if (r >= 0) uk_dv_route_note(1); /* phase9 真WiFi宿主真完成 */
        return r;
    }
    n = d->wifi_v_n < cap ? d->wifi_v_n : cap;
    for (i = 0; i < n; i++) {
        aps[i] = d->wifi_v[i];
        aps[i].connected = ((int)i == d->wifi_conn);
        aps[i].ip4 = aps[i].connected ? 0xC0A80164u : 0; /* 192.168.1.100 */
    }
    uk_dv_route_note(0); /* phase9 虚拟WiFi扫描真完成 */
    return (int)n;
}
int uk_dv_wifi_connect(uk_dv *d, const char *ssid) {
    uint32_t i;
    if (!d || !ssid) return -UK_DV_EINVAL;
    if (uk_dv_effective(d, UK_DV_WIFI) == 1)
        return -UK_DV_ENOSYS; /* 真机连接归宿主系统, guest 不代连 */
    for (i = 0; i < d->wifi_v_n; i++)
        if (!strcmp(d->wifi_v[i].ssid, ssid)) { d->wifi_conn = (int)i; return 0; }
    return -UK_DV_ENODEV;
}
int uk_dv_wifi_info(uk_dv *d, uk_dv_wifi_ap *o, int *is_real) {
    int e;
    if (!d || !o) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_WIFI);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        int r;
        if (!d->host.wifi_info) return -UK_DV_ENODEV;
        r = d->host.wifi_info(d->host.user, o);
        if (r >= 0) uk_dv_route_note(1); /* phase9 真WiFi信息宿主真完成 */
        return r;
    }
    if (d->wifi_conn < 0) { memset(o, 0, sizeof(*o));
        uk_dv_route_note(0); /* phase9 虚拟WiFi信息真完成 */
        return 0; }
    *o = d->wifi_v[d->wifi_conn]; o->connected = 1; o->ip4 = 0xC0A80164u;
    uk_dv_route_note(0); /* phase9 虚拟WiFi信息真完成 */
    return 0;
}

/* ---- 9 声音输出 ---- */
int uk_dv_audio_write(uk_dv *d, const int16_t *pcm, uint32_t frames,
                      uint32_t rate, uint32_t ch, int *is_real) {
    int e; uint32_t i;
    if (!d || !pcm || !frames || !uk_dv_audio_format_ok(rate, ch) ||
        !uk_dv_audio_fmt_match(d, UK_DV_AUDIO_OUT, rate, ch))
        return -UK_DV_EINVAL; /* phase3: 与协商格式不一致响亮拒 */
    if (!d->audio_focus) return 0; /* 焦点丢失暂停, 不继续出声 */
    e = uk_dv_effective(d, UK_DV_AUDIO_OUT);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        int r = d->host.audio_write(d->host.user, pcm, frames, rate, ch);
        if (r > 0) uk_dv_route_note(1); /* phase9 真声音宿主真完成 */
        return r;
    }
    for (i = 0; i < frames * ch; i++)
        d->audio_v_checksum = d->audio_v_checksum * 31u + (uint16_t)pcm[i];
    d->audio_v_frames += frames;
    uk_dv_route_note(0); /* phase9 虚拟声音真完成 */
    return (int)frames;
}
uint64_t uk_dv_audio_virtual_frames(uk_dv *d) { return d ? d->audio_v_frames : 0; }
uint32_t uk_dv_audio_virtual_checksum(uk_dv *d) { return d ? d->audio_v_checksum : 0; }

int uk_dv_audio_format_ok(uint32_t rate, uint32_t ch) {
    /* DEVICE-HAL phase3 支持集扩面 (旧 44100/48000x1/2 子集不变,
     * 8000 仍不支持): 多采样率 + 多声道 1/2/4/6/8 */
    return (rate == 16000 || rate == 22050 || rate == 32000 ||
            rate == 44100 || rate == 48000 || rate == 96000) &&
           (ch == 1 || ch == 2 || ch == 4 || ch == 6 || ch == 8);
}
/* DEVICE-HAL phase3 协商槽: mic=0 audio_out=1, 其余 -1 */
static int uk_dv_audio_slot(int dev) {
    return dev == UK_DV_MIC ? 0 : dev == UK_DV_AUDIO_OUT ? 1 : -1;
}
static int uk_dv_audio_fmt_match(uk_dv *d, int dev, uint32_t rate,
                                 uint32_t ch) {
    int s = uk_dv_audio_slot(dev);
    if (s < 0 || !d->audio_fmt_rate[s]) return 1; /* 未协商不约束 */
    return d->audio_fmt_rate[s] == rate && d->audio_fmt_ch[s] == ch;
}
int uk_dv_audio_negotiate(uk_dv *d, int dev, uint32_t req_rate,
                          uint32_t req_ch, uint32_t *out_rate,
                          uint32_t *out_ch, int *is_real) {
    static const uint32_t rates[] = {16000, 22050, 32000,
                                     44100, 48000, 96000};
    static const uint32_t chans[] = {1, 2, 4, 6, 8};
    int s, e, i; uint32_t rate = 0, ch = 1, best = 0xffffffffu;
    if (!d || !out_rate || !out_ch || (s = uk_dv_audio_slot(dev)) < 0)
        return -UK_DV_EINVAL;
    if (req_rate < 8000 || req_rate > 192000 || req_ch < 1 || req_ch > 8)
        return -UK_DV_ERANGE;
    e = uk_dv_effective(d, dev);
    if (e < 0) return e; /* REAL 无宿主/无权限不回退虚拟协商 */
    if (e == 1) {
        int r;
        if (!d->host.audio_negotiate) return -UK_DV_ENOSYS;
        r = d->host.audio_negotiate(d->host.user, dev, req_rate, req_ch,
                                    &rate, &ch);
        if (r < 0) return r; /* 宿主拒绝不入账 */
        if (!uk_dv_audio_format_ok(rate, ch)) return -UK_DV_EIO;
    } else {
        for (i = 0; i < 6; i++) { /* 最近采样率, 平局取高 */
            uint32_t diff = rates[i] > req_rate
                ? rates[i] - req_rate : req_rate - rates[i];
            if (diff < best || (diff == best && rates[i] > rate)) {
                best = diff; rate = rates[i];
            }
        }
        for (i = 0; i < 5; i++) /* 声道向下取支持档 */
            if (chans[i] <= req_ch) ch = chans[i];
    }
    d->audio_fmt_rate[s] = rate; d->audio_fmt_ch[s] = ch;
    *out_rate = rate; *out_ch = ch;
    if (is_real) *is_real = e;
    uk_dv_route_note(e == 1); /* MACHINE-DIRECT phase10 协商真完成 */
    return 0;
}
int uk_dv_audio_get_format(uk_dv *d, int dev, uk_dv_audio_format *out) {
    int s;
    if (!d || !out || (s = uk_dv_audio_slot(dev)) < 0)
        return -UK_DV_EINVAL;
    out->negotiated = d->audio_fmt_rate[s] != 0;
    out->rate = d->audio_fmt_rate[s];
    out->channels = d->audio_fmt_ch[s];
    return 0;
}
int uk_dv_audio_format_clear(uk_dv *d, int dev) {
    int s;
    if (!d || (s = uk_dv_audio_slot(dev)) < 0) return -UK_DV_EINVAL;
    d->audio_fmt_rate[s] = 0; d->audio_fmt_ch[s] = 0; /* 真删协商 */
    return 0;
}
int uk_dv_mic_acquire(uk_dv *d, uint32_t owner) {
    if (!d || !owner) return -UK_DV_EINVAL;
    if (d->mic_owner && d->mic_owner != owner) return -UK_DV_EBUSY;
    d->mic_owner = owner; return 0;
}
int uk_dv_mic_release(uk_dv *d, uint32_t owner) {
    if (!d || d->mic_owner != owner) return -UK_DV_EINVAL;
    d->mic_owner = 0; return 0;
}
int uk_dv_audio_set_focus(uk_dv *d, int f) {
    if (!d) return -UK_DV_EINVAL;
    d->audio_focus = !!f; return 0;
}

int uk_dv_location_get_tier(uk_dv *d, int fine, uk_dv_location *o, int *is_real) {
    int r = uk_dv_location_get(d, o, is_real);
    if (r != 0) return r;
    if (o->time_ms < d->loc_last_time) o->time_ms = d->loc_last_time;
    d->loc_last_time = o->time_ms;
    if (!fine) { /* 粗档: 半径下限1000m + 坐标粗化到0.01度, 不回细值 */
        if (o->accuracy_m < 1000.0f) o->accuracy_m = 1000.0f;
        o->lat = (double)((int64_t)(o->lat * 100.0)) / 100.0;
        o->lon = (double)((int64_t)(o->lon * 100.0)) / 100.0;
    }
    return 0;
}

/* ---- DEVICE-HAL phase1 相机/传感器双档 + 设备/HAL 名单源 ---- */
int uk_dv_camera_count(uk_dv *d, int *is_real) {
    int e;
    if (!d) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        int n;
        if (!d->host.camera_count) return 1; /* 缺省不冒充宿主真完成 */
        n = d->host.camera_count(d->host.user);
        if (n < 0) return -UK_DV_EIO;
        uk_dv_route_note(1); /* MACHINE-DIRECT phase10 真计数完成 */
        return n;
    }
    uk_dv_route_note(0); /* MACHINE-DIRECT phase10 虚拟计数完成 */
    return (int)UK_DV_CAMERA_VIRTUAL_COUNT;
}
int uk_dv_camera_capture(uk_dv *d, uint32_t cam_id, uint32_t w, uint32_t h,
                         uint8_t *rgb, size_t cap, int *is_real) {
    int e; uint32_t x, y; size_t need;
    if (!d || !rgb || w < 16 || w > 1920 || h < 16 || h > 1080)
        return -UK_DV_EINVAL;
    need = (size_t)w * h * 3;
    if (cap < need) return -UK_DV_ERANGE; /* 不截断冒充整帧 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不回退虚拟帧 */
    if (is_real) *is_real = e;
    if (e == 1) {
        int r = d->host.camera_capture(d->host.user, cam_id, w, h, rgb, cap);
        if (r < 0) return r;
        if (r != (int)need) return -UK_DV_EIO; /* 宿主短帧大声失败 */
        uk_dv_route_note(1); /* phase9 真相机宿主真完成 */
        return r;
    }
    if (cam_id >= UK_DV_CAMERA_VIRTUAL_COUNT) return -UK_DV_ENODEV;
    /* DEVICE-HAL phase2: 已开会话参数确定性进虚拟帧 (默认参数
     * zoom1000/exposure0/flash0 与 phase1 帧逐字节同); 未开不套用。 */
    {
        uint32_t zoom = 1000, focus = 500, flash = 0; int32_t ev = 0;
        if (d->camera_open == (int32_t)cam_id) {
            zoom = d->camera_zoom; focus = d->camera_focus;
            ev = d->camera_exposure; flash = d->camera_flash;
        }
        for (y = 0; y < h; y++) for (x = 0; x < w; x++) {
            uint8_t *p = rgb + ((size_t)y * w + x) * 3;
            int32_t r = (int32_t)(x * 255 / (w - 1) * zoom / 1000) +
                        ev / 8;
            int32_t g = (int32_t)(y * 255 / (h - 1) * zoom / 1000) +
                        ev / 8;
            p[0] = (uint8_t)(r < 0 ? 0 : r > 255 ? 255 : r);
            p[1] = (uint8_t)(g < 0 ? 0 : g > 255 ? 255 : g);
            p[2] = (uint8_t)((cam_id * 64 + d->camera_v_frames +
                              ((int32_t)focus - 500) / 16 +
                              (flash == 1 ? 32 : 0)) & 255);
        }
    }
    d->camera_v_frames++;
    uk_dv_route_note(0); /* phase9 虚拟相机真完成 */
    return (int)need;
}
uint64_t uk_dv_camera_virtual_frames(uk_dv *d) {
    return d ? d->camera_v_frames : 0;
}
/* ---- DEVICE-HAL phase2 相机预览会话/参数 ---- */
int uk_dv_camera_open(uk_dv *d, uint32_t cam_id, int *is_real) {
    int e, n;
    if (!d) return -UK_DV_EINVAL;
    if (d->camera_open >= 0) return -UK_DV_EBUSY; /* 独占会话 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不冒充已开 */
    n = uk_dv_camera_count(d, NULL);
    if (n < 0) return n;
    if (cam_id >= (uint32_t)n) return -UK_DV_ENODEV;
    if (is_real) *is_real = e;
    d->camera_open = (int32_t)cam_id;
    uk_dv_camera_session_reset(d);
    return 0;
}
int uk_dv_camera_close(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    d->camera_open = -1; /* 真删会话, 参数/编码/流复位不留假象 */
    uk_dv_camera_session_reset(d);
    return 0;
}
int uk_dv_camera_set_params(uk_dv *d, uint32_t cam_id, uint32_t zoom,
                            uint32_t focus, int32_t exposure,
                            uint32_t flash) {
    int e, r;
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    if (zoom < 1000 || zoom > 8000 || focus > 1000 ||
        exposure < -2000 || exposure > 2000 || flash > 2)
        return -UK_DV_ERANGE;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (e == 1) {
        if (!d->host.camera_set_params) return -UK_DV_ENOSYS;
        r = d->host.camera_set_params(d->host.user, cam_id, zoom,
                                      focus, exposure, flash);
        if (r < 0) return r; /* 宿主拒绝不改模型值冒充 */
    }
    d->camera_zoom = zoom; d->camera_focus = focus;
    d->camera_exposure = exposure; d->camera_flash = flash;
    uk_dv_route_note(e == 1); /* MACHINE-DIRECT phase10 参数真完成 */
    return 0;
}
int uk_dv_camera_get_params(uk_dv *d, uint32_t cam_id,
                            uk_dv_camera_params *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    open = d->camera_open == (int32_t)cam_id;
    out->open = open; out->cam_id = cam_id;
    out->zoom_permille = open ? d->camera_zoom : 1000;
    out->focus_permille = open ? d->camera_focus : 500;
    out->exposure_permille = open ? d->camera_exposure : 0;
    out->flash_mode = open ? d->camera_flash : 0;
    out->preview_frames = open ? d->camera_preview_frames : 0;
    return 0;
}
int uk_dv_camera_preview(uk_dv *d, uint32_t cam_id, uint32_t w,
                         uint32_t h, uint8_t *rgb, size_t cap,
                         int *is_real) {
    int r;
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    r = uk_dv_camera_capture(d, cam_id, w, h, rgb, cap, is_real);
    if (r > 0) d->camera_preview_frames++;
    return r;
}
/* ---- DEVICE-HAL phase4 相机编码 (真 baseline JPEG) + 预览流 ---- */
/* 自写 baseline JPEG 编码器: YCbCr 4:4:4, 8x8 DCT, 平坦量化表
 * (quality 映射步长), 自选定长 Huffman 表 (DC 4bit/AC 8bit,
 * DHT 如实声明) —— 输出为标准 JFIF, 可被标准解码器解开,
 * 不拿私有容器冒充 JPEG。 */
static const uint8_t uk_dv_jpeg_zigzag[64] = {
    0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,
    12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,
    35,42,49,56,57,50,43,36,29,22,15,23,30,37,44,51,
    58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63
};
typedef struct {
    uint8_t *buf; size_t len, cap;
    uint32_t acc; int nbits; int err;
} uk_dv_jpeg_w;
static void uk_dv_jpeg_byte(uk_dv_jpeg_w *w, uint8_t b) {
    if (w->err) return;
    if (w->len == w->cap) {
        size_t nc = w->cap ? w->cap * 2 : 4096;
        uint8_t *nb = (uint8_t *)realloc(w->buf, nc);
        if (!nb) { w->err = 1; return; }
        w->buf = nb; w->cap = nc;
    }
    w->buf[w->len++] = b;
}
static void uk_dv_jpeg_marker(uk_dv_jpeg_w *w, uint8_t m) {
    uk_dv_jpeg_byte(w, 0xFF); uk_dv_jpeg_byte(w, m);
}
static void uk_dv_jpeg_u16(uk_dv_jpeg_w *w, uint32_t v) {
    uk_dv_jpeg_byte(w, (uint8_t)(v >> 8));
    uk_dv_jpeg_byte(w, (uint8_t)v);
}
static void uk_dv_jpeg_bits(uk_dv_jpeg_w *w, uint32_t code, int len) {
    w->acc = (w->acc << len) | (code & ((1u << len) - 1u));
    w->nbits += len;
    while (w->nbits >= 8) {
        uint8_t b = (uint8_t)(w->acc >> (w->nbits - 8));
        uk_dv_jpeg_byte(w, b);
        if (b == 0xFF) uk_dv_jpeg_byte(w, 0x00); /* 字节填充 */
        w->nbits -= 8;
        w->acc &= w->nbits ? ((1u << w->nbits) - 1u) : 0u;
    }
}
static int uk_dv_jpeg_category(int v) {
    int a = v < 0 ? -v : v, c = 0;
    while (a) { c++; a >>= 1; }
    return c;
}
static void uk_dv_jpeg_value(uk_dv_jpeg_w *w, int v, int cat) {
    if (!cat) return;
    uk_dv_jpeg_bits(w, (uint32_t)(v > 0 ? v : v - 1), cat);
}
static void uk_dv_jpeg_block(uk_dv_jpeg_w *w, const int coef[64],
                             int *dc_pred) {
    int zz[64], i, run, diff, cat;
    for (i = 0; i < 64; i++) zz[i] = coef[uk_dv_jpeg_zigzag[i]];
    diff = zz[0] - *dc_pred; *dc_pred = zz[0];
    cat = uk_dv_jpeg_category(diff);
    uk_dv_jpeg_bits(w, (uint32_t)cat, 4); /* DC 定长码 = 类别 */
    uk_dv_jpeg_value(w, diff, cat);
    run = 0;
    for (i = 1; i < 64; i++) {
        if (!zz[i]) { run++; continue; }
        while (run > 15) { /* ZRL 定长码 161 */
            uk_dv_jpeg_bits(w, 161, 8); run -= 16;
        }
        cat = uk_dv_jpeg_category(zz[i]);
        if (cat > 10) cat = 10; /* 量化后幅值域内不触发, 防御钳制 */
        uk_dv_jpeg_bits(w, (uint32_t)(1 + run * 10 + (cat - 1)), 8);
        uk_dv_jpeg_value(w, zz[i], cat);
        run = 0;
    }
    if (run) uk_dv_jpeg_bits(w, 0, 8); /* EOB 定长码 0 */
}
/* DEVICE-HAL phase5: app1 非空时在 APP0 后注入 APP1 段
 * (payload 含 "Exif\0\0"+TIFF, 长度须 <=65533-2 由调用方核) */
static int uk_dv_jpeg_encode_rgb(const uint8_t *rgb, uint32_t wdt,
                                 uint32_t hgt, uint32_t quality,
                                 const uint8_t *app1, size_t app1_len,
                                 uint8_t *out, size_t cap) {
    uk_dv_jpeg_w w; uint32_t bx, by; int comp, dc_pred[3] = {0, 0, 0};
    int qstep = quality >= 100 ? 1 : (int)(101 - quality) / 2 + 1;
    memset(&w, 0, sizeof(w));
    uk_dv_jpeg_marker(&w, 0xD8); /* SOI */
    uk_dv_jpeg_marker(&w, 0xE0); /* APP0 JFIF */
    uk_dv_jpeg_u16(&w, 16);
    { const uint8_t jfif[14] = {'J','F','I','F',0,1,1,0,0,1,0,1,0,0};
      int i; for (i = 0; i < 14; i++) uk_dv_jpeg_byte(&w, jfif[i]); }
    if (app1 && app1_len) { /* DEVICE-HAL phase5 APP1 Exif */
        size_t i;
        uk_dv_jpeg_marker(&w, 0xE1);
        uk_dv_jpeg_u16(&w, (uint32_t)(app1_len + 2));
        for (i = 0; i < app1_len; i++) uk_dv_jpeg_byte(&w, app1[i]);
    }
    for (comp = 0; comp < 2; comp++) { /* DQT 亮度/色度 */
        int i, step = comp ? qstep * 2 : qstep;
        if (step > 255) step = 255;
        uk_dv_jpeg_marker(&w, 0xDB); uk_dv_jpeg_u16(&w, 67);
        uk_dv_jpeg_byte(&w, (uint8_t)comp);
        for (i = 0; i < 64; i++) uk_dv_jpeg_byte(&w, (uint8_t)step);
    }
    uk_dv_jpeg_marker(&w, 0xC0); /* SOF0 baseline */
    uk_dv_jpeg_u16(&w, 17); uk_dv_jpeg_byte(&w, 8);
    uk_dv_jpeg_u16(&w, hgt); uk_dv_jpeg_u16(&w, wdt);
    uk_dv_jpeg_byte(&w, 3);
    uk_dv_jpeg_byte(&w, 1); uk_dv_jpeg_byte(&w, 0x11);
    uk_dv_jpeg_byte(&w, 0);
    uk_dv_jpeg_byte(&w, 2); uk_dv_jpeg_byte(&w, 0x11);
    uk_dv_jpeg_byte(&w, 1);
    uk_dv_jpeg_byte(&w, 3); uk_dv_jpeg_byte(&w, 0x11);
    uk_dv_jpeg_byte(&w, 1);
    { /* DHT: DC/AC x 亮度/色度, 定长码如实声明 */
        static const uint8_t ids[4] = {0x00, 0x10, 0x01, 0x11};
        int t, i, run, size;
        for (t = 0; t < 4; t++) {
            int is_ac = ids[t] & 0x10;
            uk_dv_jpeg_marker(&w, 0xC4);
            uk_dv_jpeg_u16(&w, is_ac ? 181 : 31);
            uk_dv_jpeg_byte(&w, ids[t]);
            for (i = 0; i < 16; i++)
                uk_dv_jpeg_byte(&w, (uint8_t)(
                    is_ac ? (i == 7 ? 162 : 0) : (i == 3 ? 12 : 0)));
            if (!is_ac) {
                for (i = 0; i < 12; i++) uk_dv_jpeg_byte(&w, (uint8_t)i);
            } else {
                uk_dv_jpeg_byte(&w, 0x00); /* EOB */
                for (run = 0; run < 16; run++)
                    for (size = 1; size <= 10; size++)
                        uk_dv_jpeg_byte(&w,
                            (uint8_t)((run << 4) | size));
                uk_dv_jpeg_byte(&w, 0xF0); /* ZRL */
            }
        }
    }
    uk_dv_jpeg_marker(&w, 0xDA); /* SOS */
    uk_dv_jpeg_u16(&w, 12); uk_dv_jpeg_byte(&w, 3);
    uk_dv_jpeg_byte(&w, 1); uk_dv_jpeg_byte(&w, 0x00);
    uk_dv_jpeg_byte(&w, 2); uk_dv_jpeg_byte(&w, 0x11);
    uk_dv_jpeg_byte(&w, 3); uk_dv_jpeg_byte(&w, 0x11);
    uk_dv_jpeg_byte(&w, 0); uk_dv_jpeg_byte(&w, 63);
    uk_dv_jpeg_byte(&w, 0);
    for (by = 0; by < hgt; by += 8)
    for (bx = 0; bx < wdt; bx += 8)
    for (comp = 0; comp < 3; comp++) {
        double blk[64]; int coef[64], x, y, u, v;
        int step = comp ? qstep * 2 : qstep;
        if (step > 255) step = 255;
        for (y = 0; y < 8; y++) for (x = 0; x < 8; x++) {
            uint32_t sx = bx + x < wdt ? bx + x : wdt - 1;
            uint32_t sy = by + y < hgt ? by + y : hgt - 1;
            const uint8_t *p = rgb + ((size_t)sy * wdt + sx) * 3;
            double r = p[0], g = p[1], b = p[2], val;
            if (comp == 0) val = 0.299 * r + 0.587 * g + 0.114 * b;
            else if (comp == 1)
                val = -0.16873589 * r - 0.33126411 * g + 0.5 * b + 128;
            else
                val = 0.5 * r - 0.41868759 * g - 0.08131241 * b + 128;
            blk[y * 8 + x] = val - 128.0;
        }
        for (v = 0; v < 8; v++) for (u = 0; u < 8; u++) {
            double sum = 0;
            for (y = 0; y < 8; y++) for (x = 0; x < 8; x++)
                sum += blk[y * 8 + x] *
                    cos((2 * x + 1) * u * 3.141592653589793 / 16.0) *
                    cos((2 * y + 1) * v * 3.141592653589793 / 16.0);
            sum *= 0.25 * (u ? 1.0 : 0.7071067811865476) *
                          (v ? 1.0 : 0.7071067811865476);
            coef[v * 8 + u] = (int)lrint(sum / step);
        }
        uk_dv_jpeg_block(&w, coef, &dc_pred[comp]);
    }
    if (w.nbits) uk_dv_jpeg_bits(&w, (1u << (8 - w.nbits)) - 1u,
                                 8 - w.nbits); /* 补 1 填充 */
    uk_dv_jpeg_marker(&w, 0xD9); /* EOI */
    if (w.err) { free(w.buf); return -UK_DV_EIO; }
    if (w.len > cap) { free(w.buf); return -UK_DV_ERANGE; }
    memcpy(out, w.buf, w.len);
    { int n = (int)w.len; free(w.buf); return n; }
}
/* ---- DEVICE-HAL phase5 虚拟 JPEG EXIF (APP1/TIFF) + 缩略图 ---- */
static void uk_dv_exif_put16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void uk_dv_exif_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void uk_dv_exif_entry(uint8_t *p, uint32_t tag, uint32_t type,
                             uint32_t count, uint32_t value) {
    uk_dv_exif_put16(p, tag); uk_dv_exif_put16(p + 2, type);
    uk_dv_exif_put32(p + 4, count); uk_dv_exif_put32(p + 8, value);
}
/* DEVICE-HAL phase6: 数据区 blob 分配 (偶对齐, 返回 TIFF 内偏移) */
static size_t uk_dv_exif_blob(uint8_t *t, size_t *cursor,
                              const void *data, size_t len) {
    size_t off = (*cursor + 1) & ~(size_t)1;
    memcpy(t + off, data, len);
    *cursor = off + len;
    return off;
}
static size_t uk_dv_exif_rational(uint8_t *t, size_t *cursor,
                                  uint32_t num, uint32_t den) {
    uint8_t b[8];
    uk_dv_exif_put32(b, num); uk_dv_exif_put32(b + 4, den);
    return uk_dv_exif_blob(t, cursor, b, 8);
}
/* DEVICE-HAL phase12: SRATIONAL blob (APEX 有符号有理数) */
static size_t uk_dv_exif_srational(uint8_t *t, size_t *cursor,
                                   int32_t num, int32_t den) {
    uint8_t b[8];
    uk_dv_exif_put32(b, (uint32_t)num);
    uk_dv_exif_put32(b + 4, (uint32_t)den);
    return uk_dv_exif_blob(t, cursor, b, 8);
}
/* DEVICE-HAL phase14: RATIONAL[count] 数组 blob (IFD0 色彩面) */
static size_t uk_dv_exif_rationals(uint8_t *t, size_t *cursor,
                                   const uint32_t *num,
                                   const uint32_t *den, int count) {
    uint8_t b[48]; int i;
    for (i = 0; i < count; i++) {
        uk_dv_exif_put32(b + i * 8, num[i]);
        uk_dv_exif_put32(b + i * 8 + 4, den[i]);
    }
    return uk_dv_exif_blob(t, cursor, b, (size_t)count * 8);
}
/* DEVICE-HAL phase6: ASCII 标签 (<=4B 内联值字段, 否则数据区) */
static void uk_dv_exif_ascii(uint8_t *t, size_t *cursor, size_t at,
                             uint32_t tag, const char *str) {
    size_t len = strlen(str) + 1;
    if (len <= 4) {
        uint32_t v = 0; size_t i;
        for (i = 0; i < len; i++)
            v |= (uint32_t)(uint8_t)str[i] << (8 * i);
        uk_dv_exif_entry(t + at, tag, 2, (uint32_t)len, v);
    } else
        uk_dv_exif_entry(t + at, tag, 2, (uint32_t)len,
            (uint32_t)uk_dv_exif_blob(t, cursor, str, len));
}
/* DEVICE-HAL phase20: SHORT[count] 标签 (<=2 内联, 否则数据区) */
static void uk_dv_exif_shorts(uint8_t *t, size_t *cursor, size_t at,
                              uint32_t tag, const uint16_t *vals,
                              uint32_t count) {
    if (count <= 2) {
        uint32_t v = count ? vals[0] : 0;
        if (count == 2) v |= (uint32_t)vals[1] << 16;
        uk_dv_exif_entry(t + at, tag, 3, count, v);
    } else {
        uint8_t bb[768 * 2]; uint32_t i;
        for (i = 0; i < count; i++)
            uk_dv_exif_put16(bb + i * 2, vals[i]);
        uk_dv_exif_entry(t + at, tag, 3, count,
            (uint32_t)uk_dv_exif_blob(t, cursor, bb,
                                      (size_t)count * 2));
    }
}
/* DEVICE-HAL phase22: DOUBLE[count] 标签 (type12, 恒数据区,
 * 位模式小端显式序列化不靠宿主字节序) */
static void uk_dv_exif_doubles(uint8_t *t, size_t *cursor, size_t at,
                               uint32_t tag, const double *vals,
                               uint32_t count) {
    uint8_t bb[4 * 8]; uint32_t i;
    for (i = 0; i < count; i++) {
        uint64_t bits; memcpy(&bits, &vals[i], 8);
        uk_dv_exif_put32(bb + i * 8, (uint32_t)bits);
        uk_dv_exif_put32(bb + i * 8 + 4, (uint32_t)(bits >> 32));
    }
    uk_dv_exif_entry(t + at, tag, 12, count,
        (uint32_t)uk_dv_exif_blob(t, cursor, bb, (size_t)count * 8));
}
/* DEVICE-HAL phase9: UNDEFINED "ASCII\0\0\0"+文本标签
 * (GPSProcessingMethod/GPSAreaInformation, 恒数据区) */
static void uk_dv_exif_undef_ascii(uint8_t *t, size_t *cursor,
                                   size_t at, uint32_t tag,
                                   const char *str) {
    uint8_t b[72]; size_t len = strlen(str); /* phase13 UserComment<=63 */
    memcpy(b, "ASCII\0\0\0", 8); memcpy(b + 8, str, len);
    uk_dv_exif_entry(t + at, tag, 7, (uint32_t)(8 + len),
        (uint32_t)uk_dv_exif_blob(t, cursor, b, 8 + len));
}
/* DEVICE-HAL phase10: UNDEFINED 原始文本字节标签
 * (DeviceSettingDescription, <=4B 内联否则数据区, 无 NUL) */
static void uk_dv_exif_undef_text(uint8_t *t, size_t *cursor,
                                  size_t at, uint32_t tag,
                                  const char *str) {
    size_t len = strlen(str), i;
    if (len <= 4) {
        uint32_t v = 0;
        for (i = 0; i < len; i++)
            v |= (uint32_t)(uint8_t)str[i] << (8 * i);
        uk_dv_exif_entry(t + at, tag, 7, (uint32_t)len, v);
    } else
        uk_dv_exif_entry(t + at, tag, 7, (uint32_t)len,
            (uint32_t)uk_dv_exif_blob(t, cursor, str, len));
}
/* DEVICE-HAL phase10: UNDEFINED[4] 内联打包 (版本/分量序) */
static uint32_t uk_dv_exif_pack4(const uint8_t b[4]) {
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
/* DEVICE-HAL phase6: 微度绝对值 -> 度/分/秒三有理数 blob */
static size_t uk_dv_exif_dms(uint8_t *t, size_t *cursor, int32_t e6) {
    uint32_t a = e6 < 0 ? (uint32_t)-e6 : (uint32_t)e6;
    uint32_t deg = a / 1000000u, rem = a % 1000000u;
    uint32_t min = rem * 60u / 1000000u, rem2 = rem * 60u % 1000000u;
    uint8_t b[24];
    uk_dv_exif_put32(b, deg); uk_dv_exif_put32(b + 4, 1);
    uk_dv_exif_put32(b + 8, min); uk_dv_exif_put32(b + 12, 1);
    /* 秒 = rem2*60/1e6 = rem2*3/50000 */
    uk_dv_exif_put32(b + 16, rem2 * 3u);
    uk_dv_exif_put32(b + 20, 50000u);
    return uk_dv_exif_blob(t, cursor, b, 24);
}
/* 构建 APP1 payload ("Exif\0\0"+TIFF 小端): IFD0 Make/Model/
 * Orientation/Software/DateTime/ExifIFD/GPSIFD 指针, ExifIFD
 * ExposureTime/FNumber/ISO/Flash/FocalLength/PixelX/YDimension,
 * GPS IFD Version/Ref/度分秒/高度, 有缩略图时 IFD1 指向内嵌
 * 真 baseline JPEG (原帧最近邻降采样同编码器)。基础元数据
 * 未设时 Orientation 缺省 1。返回 malloc 缓冲与长度, 失败
 * NULL (调用方 -ERANGE 明示)。 */
static uint8_t *uk_dv_exif_build(uk_dv *d, const uint8_t *rgb,
                                 uint32_t w, uint32_t h,
                                 uint32_t quality, size_t *out_len) {
    int has_dt = d->camera_exif_set && d->camera_exif_datetime[0];
    int has_thumb = d->camera_exif_set && d->camera_exif_thumb_w;
    int ext = d->camera_exif_ext_set;
    int has_make = ext && d->camera_exif_make[0];
    int has_model = ext && d->camera_exif_model[0];
    int has_soft = ext && d->camera_exif_software[0];
    int has_exp = ext && d->camera_exif_exposure_den;
    int has_fn = ext && d->camera_exif_fnumber_den;
    int has_focal = ext && d->camera_exif_focal_den;
    int has_iso = ext && d->camera_exif_iso;
    int has_flash = ext && d->camera_exif_flash >= 0;
    int has_gps = ext && d->camera_exif_has_gps;
    /* DEVICE-HAL phase7 余标签 */
    int ext2 = d->camera_exif_ext2_set;
    int has_dto = ext2 && d->camera_exif_dt_original[0];
    int has_off = ext2 && d->camera_exif_offset_original[0];
    int has_meter = ext2 && d->camera_exif_metering >= 0;
    int has_wb = ext2 && d->camera_exif_white_balance >= 0;
    int has_gtime = ext2 && d->camera_exif_has_gps_time;
    int has_gdate = ext2 && d->camera_exif_gps_date[0];
    int has_gspeed = ext2 && d->camera_exif_gps_speed_ref;
    int has_gdir = ext2 && d->camera_exif_gps_direction_ref;
    /* DEVICE-HAL phase8 余标签续 */
    int ext3 = d->camera_exif_ext3_set;
    int has_eprog = ext3 && d->camera_exif_exposure_program >= 0;
    int has_sensing = ext3 && d->camera_exif_sensing >= 0;
    int has_scene = ext3 && d->camera_exif_scene_capture >= 0;
    int has_gtrack = ext3 && d->camera_exif_gps_track_ref;
    int has_gdest = ext3 && d->camera_exif_has_gps_dest;
    int has_gbearing = ext3 && d->camera_exif_gps_dest_bearing_ref;
    int has_gdist = ext3 && d->camera_exif_gps_dest_distance_ref;
    /* DEVICE-HAL phase9 余标签续二 */
    int ext4 = d->camera_exif_ext4_set;
    int has_light = ext4 && d->camera_exif_light_source >= 0;
    int has_custom = ext4 && d->camera_exif_custom_rendered >= 0;
    int has_expmode = ext4 && d->camera_exif_exposure_mode >= 0;
    int has_dzoom = ext4 && d->camera_exif_dzoom_den;
    int has_focal35 = ext4 && d->camera_exif_focal_35mm;
    int has_gain = ext4 && d->camera_exif_gain_control >= 0;
    int has_contrast = ext4 && d->camera_exif_contrast >= 0;
    int has_sat = ext4 && d->camera_exif_saturation >= 0;
    int has_sharp = ext4 && d->camera_exif_sharpness >= 0;
    int has_sdr = ext4 && d->camera_exif_subject_dist_range >= 0;
    int has_gdatum = ext4 && d->camera_exif_gps_map_datum[0];
    int has_gproc = ext4 && d->camera_exif_gps_processing[0];
    int has_garea = ext4 && d->camera_exif_gps_area[0];
    int has_gdiff = ext4 && d->camera_exif_gps_differential >= 0;
    int has_ghpos = ext4 && d->camera_exif_gps_hpos_den;
    /* DEVICE-HAL phase10 余标签续三 */
    int ext5 = d->camera_exif_ext5_set;
    int has_exifver = ext5 && d->camera_exif_version[0];
    int has_components = ext5 && d->camera_exif_components[0] >= 0;
    int has_flashpix = ext5 && d->camera_exif_flashpix_version[0];
    int has_colorspace = ext5 && d->camera_exif_color_space >= 0;
    int has_filesource = ext5 && d->camera_exif_file_source >= 0;
    int has_scenetype = ext5 && d->camera_exif_scene_type >= 0;
    int has_devsetting = ext5 && d->camera_exif_device_setting[0];
    int has_uniqueid = ext5 && d->camera_exif_image_unique_id[0];
    int has_owner = ext5 && d->camera_exif_camera_owner[0];
    int has_bodyserial = ext5 && d->camera_exif_body_serial[0];
    int has_lensspec = ext5 && d->camera_exif_lens_spec_den[0];
    int has_lensmake = ext5 && d->camera_exif_lens_make[0];
    int has_lensmodel = ext5 && d->camera_exif_lens_model[0];
    int has_lensserial = ext5 && d->camera_exif_lens_serial[0];
    /* DEVICE-HAL phase11 余标签续四 */
    int ext6 = d->camera_exif_ext6_set;
    int has_senstype = ext6 && d->camera_exif_sensitivity_type >= 0;
    int has_sos = ext6 && d->camera_exif_std_output_sens;
    int has_rei = ext6 && d->camera_exif_recommended_ei;
    int has_isospeed = ext6 && d->camera_exif_iso_speed;
    int has_isolat = ext6 && d->camera_exif_iso_lat_yyy;
    int has_subjdist = ext6 && d->camera_exif_subject_dist_den;
    int has_subjarea = ext6 && d->camera_exif_subject_area_count;
    int has_flashenergy = ext6 && d->camera_exif_flash_energy_den;
    int has_focalplane = ext6 && d->camera_exif_focal_plane_x_den;
    int has_composite = ext6 && d->camera_exif_composite_image >= 0;
    /* DEVICE-HAL phase12 余标签续五 */
    int ext7 = d->camera_exif_ext7_set;
    int has_dtd = ext7 && d->camera_exif_dt_digitized[0];
    int has_offd = ext7 && d->camera_exif_offset_digitized[0];
    int has_subsec = ext7 && d->camera_exif_subsec[0];
    int has_subsec_o = ext7 && d->camera_exif_subsec_original[0];
    int has_subsec_d = ext7 && d->camera_exif_subsec_digitized[0];
    int has_shutter = ext7 && d->camera_exif_shutter_den;
    int has_aperture = ext7 && d->camera_exif_aperture_den;
    int has_brightness = ext7 && d->camera_exif_brightness_den;
    int has_bias = ext7 && d->camera_exif_bias_den;
    int has_maxap = ext7 && d->camera_exif_max_aperture_den;
    /* DEVICE-HAL phase13 余标签续六 */
    int ext8 = d->camera_exif_ext8_set;
    int has_offset = ext8 && d->camera_exif_offset_time[0];
    int has_makernote = ext8 && d->camera_exif_maker_note_len;
    int has_usercomment = ext8 && d->camera_exif_user_comment[0];
    int has_related = ext8 && d->camera_exif_related_sound[0];
    int has_srcimg = ext8 && d->camera_exif_source_image_number[1];
    int has_gamma = ext8 && d->camera_exif_gamma_den;
    /* DEVICE-HAL phase14 IFD0 分辨率/色彩面 */
    int ext9 = d->camera_exif_ext9_set;
    int has_xres = ext9 && d->camera_exif_xres_den;
    int has_yres = ext9 && d->camera_exif_yres_den;
    int has_resunit = ext9 && d->camera_exif_resolution_unit;
    int has_artist = ext9 && d->camera_exif_artist[0];
    int has_whitepoint = ext9 && d->camera_exif_white_point_den[0];
    int has_chrom = ext9 && d->camera_exif_chromaticities_den[0];
    int has_ycbcrcoeff = ext9 && d->camera_exif_ycbcr_coeff_den[0];
    int has_ycbcrpos = ext9 && d->camera_exif_ycbcr_positioning;
    int has_refbw = ext9 && d->camera_exif_ref_bw_den[0];
    int has_copyright = ext9 && d->camera_exif_copyright[0];
    /* DEVICE-HAL phase15 IFD0 图像结构面 + 合成曝光时间 */
    int ext10 = d->camera_exif_ext10_set;
    int has_imgw = ext10 && d->camera_exif_image_width;
    int has_imgl = ext10 && d->camera_exif_image_length;
    int has_bits = ext10 && d->camera_exif_bits_count;
    int has_compression = ext10 && d->camera_exif_compression;
    int has_photometric = ext10 && d->camera_exif_photometric >= 0;
    int has_samples = ext10 && d->camera_exif_samples_per_pixel;
    int has_planar = ext10 && d->camera_exif_planar_configuration;
    int has_subsampling = ext10 && d->camera_exif_ycbcr_subsampling[0];
    int has_srcexp = ext10 && d->camera_exif_source_exp_times_len;
    /* DEVICE-HAL phase16 双串/字符集面: 在场覆盖旧面同标签单发 */
    int ext11 = d->camera_exif_ext11_set;
    int has_copyright11 = ext11 &&
        (d->camera_exif_copyright_photographer[0] ||
         d->camera_exif_copyright_editor[0]);
    int has_usercomment11 = ext11 &&
        d->camera_exif_user_comment_charset;
    if (has_copyright11) has_copyright = 1;
    if (has_usercomment11) has_usercomment = 1;
    /* DEVICE-HAL phase17 余标准标签面 */
    int ext12 = d->camera_exif_ext12_set;
    int has_docname = ext12 && d->camera_exif_document_name[0];
    int has_imgdesc = ext12 && d->camera_exif_image_description[0];
    int has_hostcomp = ext12 && d->camera_exif_host_computer[0];
    int has_spectral = ext12 &&
        d->camera_exif_spectral_sensitivity[0];
    int has_cbpp = ext12 && d->camera_exif_compressed_bits_den;
    int has_subjloc = ext12 && d->camera_exif_subject_location[0];
    int has_expidx = ext12 && d->camera_exif_exposure_index_den;
    int has_cfa = ext12 && d->camera_exif_cfa_repeat_x;
    /* DEVICE-HAL phase18 TIFF-EP/IFD0 余标签面 */
    int ext13 = d->camera_exif_ext13_set;
    int has_subfile = ext13 && d->camera_exif_new_subfile_type >= 0;
    int has_thresholding = ext13 && d->camera_exif_thresholding;
    int has_fillorder = ext13 && d->camera_exif_fill_order;
    int has_pagename = ext13 && d->camera_exif_page_name[0];
    int has_pagenum = ext13 && d->camera_exif_page_number[1];
    int has_halftone = ext13 &&
        (d->camera_exif_halftone_hints[0] ||
         d->camera_exif_halftone_hints[1]);
    int has_cfadim = ext13 && d->camera_exif_cfa_repeat_dim[0];
    int has_battery = ext13 && d->camera_exif_battery_den;
    int has_icc = ext13 && d->camera_exif_intercolor_profile_len;
    int has_oecf = ext13 && d->camera_exif_oecf_columns;
    /* DEVICE-HAL phase19 TIFF-EP/IFD0 余标签续二面 */
    int ext14 = d->camera_exif_ext14_set;
    int has_subfiletype = ext14 && d->camera_exif_subfile_type;
    int has_cell = ext14 && d->camera_exif_cell_width;
    int has_xpos = ext14 && d->camera_exif_x_position_den;
    int has_ypos = ext14 && d->camera_exif_y_position_den;
    int has_grayunit = ext14 && d->camera_exif_gray_response_unit;
    int has_predictor = ext14 && d->camera_exif_predictor;
    int has_inkset = ext14 && d->camera_exif_ink_set;
    int has_numinks = ext14 && d->camera_exif_number_of_inks;
    int has_targetprinter = ext14 &&
        d->camera_exif_target_printer[0];
    int has_sfr = ext14 && d->camera_exif_sfr_columns;
    /* DEVICE-HAL phase20 TIFF-EP/IFD0 余标签续三面 */
    int ext15 = d->camera_exif_ext15_set;
    int has_graycurve = ext15 && d->camera_exif_gray_curve_count;
    int has_transfer = ext15 && d->camera_exif_transfer_count;
    int has_colormap = ext15 && d->camera_exif_colormap_entries;
    int has_samplefmt = ext15 &&
        d->camera_exif_sample_format_count;
    int has_transferrange = ext15 &&
        (d->camera_exif_transfer_range[0] ||
         d->camera_exif_transfer_range[1] ||
         d->camera_exif_transfer_range[2] ||
         d->camera_exif_transfer_range[3] ||
         d->camera_exif_transfer_range[4] ||
         d->camera_exif_transfer_range[5]);
    int has_xmlpacket = ext15 && d->camera_exif_xml_packet_len;
    /* DEVICE-HAL phase21 条带/瓷砖余标签面 */
    int ext16 = d->camera_exif_ext16_set;
    int has_rows = ext16 && d->camera_exif_rows_per_strip;
    int has_minsample = ext16 && d->camera_exif_min_count;
    int has_maxsample = ext16 && d->camera_exif_max_count;
    int has_t4 = ext16 && d->camera_exif_t4_options >= 0;
    int has_t6 = ext16 && d->camera_exif_t6_options >= 0;
    int has_tile = ext16 && d->camera_exif_tile_width;
    int has_inknames = ext16 && d->camera_exif_ink_names[0];
    int has_dotrange = ext16 &&
        (d->camera_exif_dot_range[0] || d->camera_exif_dot_range[1]);
    int has_extrasamples = ext16 && d->camera_exif_extra_count;
    /* DEVICE-HAL phase22 SMin/SMax+JPEG 余标签面 */
    int ext17 = d->camera_exif_ext17_set;
    int has_smin = ext17 && d->camera_exif_smin_count;
    int has_smax = ext17 && d->camera_exif_smax_count;
    int has_jpegproc = ext17 && d->camera_exif_jpeg_proc >= 0;
    int has_jpegrestart = ext17 && d->camera_exif_jpeg_restart >= 0;
    int has_predictors = ext17 && d->camera_exif_predictor_count;
    int has_pointtrans = ext17 &&
        d->camera_exif_point_transform_count;
    int has_indexed = ext17 && d->camera_exif_indexed >= 0;
    int has_opiproxy = ext17 && d->camera_exif_opi_proxy[0];
    /* DEVICE-HAL phase23 ClipPath 家族面 */
    int ext18 = d->camera_exif_ext18_set;
    int has_clippath = ext18 && d->camera_exif_clip_path_len;
    int has_xclip = ext18 && d->camera_exif_x_clip_units;
    int has_yclip = ext18 && d->camera_exif_y_clip_units;
    /* DEVICE-HAL phase24 TIFF/EP 余标签面 */
    int ext19 = d->camera_exif_ext19_set;
    int has_imgnum = ext19 && d->camera_exif_image_number;
    int has_secclass = ext19 &&
        d->camera_exif_security_classification;
    int has_imghist = ext19 && d->camera_exif_image_history[0];
    int has_stdid = ext19 && d->camera_exif_standard_id[0];
    int has_gps_ifd = has_gps || has_gtime || has_gdate ||
                      has_gspeed || has_gdir || has_gtrack ||
                      has_gdest || has_gbearing || has_gdist ||
                      has_gdatum || has_gproc || has_garea ||
                      has_gdiff || has_ghpos;
    uint8_t *thumb = NULL; int thumb_len = 0;
    uint32_t n0, ne, ng;
    size_t ifd0_off = 8, exif_off, gps_off = 0, ifd1_off = 0;
    size_t data_off, cursor, thumb_off = 0, total, i0, ie, ig;
    uint8_t *buf, *t;
    if (has_thumb) {
        uint32_t tw = d->camera_exif_thumb_w;
        uint32_t th = d->camera_exif_thumb_h, x, y;
        uint8_t *trgb = (uint8_t *)malloc((size_t)tw * th * 3);
        if (!trgb) return NULL;
        for (y = 0; y < th; y++) for (x = 0; x < tw; x++) {
            const uint8_t *s = rgb + ((size_t)(y * h / th) * w +
                                      x * w / tw) * 3;
            memcpy(trgb + ((size_t)y * tw + x) * 3, s, 3);
        }
        thumb = (uint8_t *)malloc((size_t)tw * th * 3 + 8192);
        if (thumb)
            thumb_len = uk_dv_jpeg_encode_rgb(
                trgb, tw, th, quality, NULL, 0, thumb,
                (size_t)tw * th * 3 + 8192);
        free(trgb);
        if (!thumb || thumb_len <= 0) { free(thumb); return NULL; }
    }
    n0 = 2u + (uint32_t)(has_make + has_model + has_soft + has_dt +
                         has_gps_ifd + has_xres + has_yres +
                         has_resunit + has_artist + has_whitepoint +
                         has_chrom + has_ycbcrcoeff + has_ycbcrpos +
                         has_refbw + has_copyright + has_imgw +
                         has_imgl + has_bits + has_compression +
                         has_photometric + has_samples + has_planar +
                         has_subsampling + has_docname + has_imgdesc +
                         has_hostcomp + has_subfile +
                         has_thresholding + has_fillorder +
                         has_pagename + has_pagenum + has_halftone +
                         has_cfadim + has_battery + has_icc +
                         has_subfiletype + 2 * has_cell +
                         has_xpos + has_ypos + has_grayunit +
                         has_predictor + has_inkset + has_numinks +
                         has_targetprinter + has_graycurve +
                         has_transfer + has_colormap +
                         has_samplefmt + has_transferrange +
                         has_xmlpacket + has_rows + has_minsample +
                         has_maxsample + has_t4 + has_t6 +
                         2 * has_tile + has_inknames +
                         has_dotrange + has_extrasamples +
                         has_smin + has_smax + has_jpegproc +
                         has_jpegrestart + has_predictors +
                         has_pointtrans + has_indexed +
                         has_opiproxy + has_clippath +
                         has_xclip + has_yclip);
    ne = 2u + (uint32_t)(has_exp + has_fn + has_iso + has_flash +
                         has_focal + has_dto + has_off + has_meter +
                         has_wb + has_eprog + has_sensing + has_scene +
                         has_light + has_custom + has_expmode +
                         has_dzoom + has_focal35 + has_gain +
                         has_contrast + has_sat + has_sharp + has_sdr +
                         has_exifver + has_components + has_flashpix +
                         has_colorspace + has_filesource +
                         has_scenetype + has_devsetting + has_uniqueid +
                         has_owner + has_bodyserial + has_lensspec +
                         has_lensmake + has_lensmodel + has_lensserial +
                         has_senstype + has_sos + has_rei +
                         has_isospeed + 2 * has_isolat + has_subjdist +
                         has_subjarea + has_flashenergy +
                         3 * has_focalplane + has_composite +
                         has_dtd + has_offd + has_subsec +
                         has_subsec_o + has_subsec_d + has_shutter +
                         has_aperture + has_brightness + has_bias +
                         has_maxap + has_offset + has_makernote +
                         has_usercomment + has_related + has_srcimg +
                         has_gamma + has_srcexp + has_spectral +
                         has_cbpp + has_subjloc + has_expidx +
                         has_cfa + has_oecf + has_sfr +
                         has_imgnum + has_secclass + has_imghist +
                         has_stdid);
    /* GPS IFD: VersionID 恒在 + 位置六项 + phase7/8 余标签 */
    ng = 1u + (has_gps ? 6u : 0u) +
         (uint32_t)(has_gtime + has_gdate + 2 * has_gspeed +
                    2 * has_gdir + 2 * has_gtrack +
                    4 * has_gdest + 2 * has_gbearing +
                    2 * has_gdist + has_gdatum + has_gproc +
                    has_garea + has_gdiff + has_ghpos);
    exif_off = ifd0_off + 2 + (size_t)n0 * 12 + 4;
    cursor = exif_off + 2 + (size_t)ne * 12 + 4;
    if (has_gps_ifd) {
        gps_off = cursor;
        cursor += 2 + (size_t)ng * 12 + 4;
    }
    if (has_thumb) {
        ifd1_off = cursor;
        cursor += 2 + 3 * 12 + 4;
    }
    data_off = cursor;
    /* 数据区上界: 三串<=32 + datetime20 + 有理数 3*8 +
     * GPS 度分秒 2*24 + 高度 8 + phase7 (dto20+offset8+
     * gps 时间 3*8+date12+速度/方向有理数 2*8), 偶对齐 +1 */
    total = data_off + 3 * 33 + 21 + 3 * 9 + 2 * 25 + 9 +
            21 + 9 + 25 + 13 + 2 * 9 +
            /* phase8: 轨迹/方位/距离有理数 3*9 + 目的地 DMS 2*25 */
            3 * 9 + 2 * 25 +
            /* phase9: dzoom/hpos 有理数 2*9 + datum33 +
             * processing/area UNDEFINED 各 (8+31)+1 */
            2 * 9 + 33 + 2 * 41 +
            /* phase10: 六串各<=33 + unique 34 + devsetting 32 +
             * lensspec 四有理数 33, 偶对齐余量 */
            6 * 33 + 34 + 33 + 33 +
            /* phase11: subjdist/subjarea/flashenergy 有理数或
             * SHORT[4] 各 9 + focalplane 两有理数 2*9 */
            3 * 9 + 2 * 9 +
            /* phase12: dtd20+offset8 + subsec 三串各<=11 +
             * SRATIONAL 五项各 9, 偶对齐余量 */
            21 + 9 + 3 * 11 + 5 * 9 +
            /* phase13: offset8 + makernote<=64 + usercomment
             * UNDEFINED (8+63)+1 + related<=13 + gamma 9 */
            9 + 65 + 72 + 13 + 9 +
            /* phase14: x/yres 2*9 + artist33 + whitepoint17 +
             * chromaticities49 + coeff25 + refbw49 + copyright65 */
            2 * 9 + 33 + 17 + 49 + 25 + 49 + 65 +
            /* phase15: bits SHORT[4] 9 + srcexp<=64 偶对齐余量 */
            9 + 65 +
            /* phase16: copyright 双串<=128 + usercomment
             * UNDEFINED (8+64)+1 (覆盖旧面仍按上界多留) */
            129 + 73 +
            /* phase17: doc/desc 各65 + host/spectral 各33 +
             * cbpp/expidx 有理数 2*9 + cfa (4+64)+1 */
            65 + 65 + 33 + 33 + 2 * 9 + 69 +
            /* phase18: pagename65 + battery9 + icc<=64 +
             * oecf (4+16*8)+1, 偶对齐余量 */
            65 + 9 + 65 + 133 +
            /* phase19: x/ypos 有理数 2*9 + targetprinter33 +
             * sfr (4+4*16+16*8)+1, 偶对齐余量 */
            2 * 9 + 33 + 197 +
            /* phase20: graycurve<=32 + transfer1536 +
             * colormap<=384 + samplefmt8 + transferrange12 +
             * xmlpacket<=256, 偶对齐余量 */
            33 + 1537 + 385 + 9 + 13 + 257 +
            /* phase21: min/max/extra SHORT[4] 各 9 + inknames65,
             * 偶对齐余量 */
            3 * 9 + 65 +
            /* phase22: smin/smax DOUBLE[4] 各 33 + pred/pt
             * SHORT[4] 各 9 + opiproxy65, 偶对齐余量 */
            2 * 33 + 2 * 9 + 65 +
            /* phase23: clippath<=128 偶对齐余量 */
            129 +
            /* phase24: imagehistory<=128 偶对齐余量 */
            129 +
            (has_thumb ? (size_t)thumb_len + 1 : 0);
    if (total + 6 + 2 > 65535) { free(thumb); return NULL; }
    buf = (uint8_t *)calloc(1, total + 6);
    if (!buf) { free(thumb); return NULL; }
    memcpy(buf, "Exif\0\0", 6);
    t = buf + 6; /* TIFF 头: 小端 II, 42, IFD0 偏移 */
    t[0] = 'I'; t[1] = 'I'; uk_dv_exif_put16(t + 2, 42);
    uk_dv_exif_put32(t + 4, (uint32_t)ifd0_off);
    cursor = data_off; i0 = 0;
    uk_dv_exif_put16(t + ifd0_off, n0);
    if (has_subfile) /* DEVICE-HAL phase18 NewSubfileType LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x00FE, 4,
            1, (uint32_t)d->camera_exif_new_subfile_type);
    if (has_subfiletype) /* DEVICE-HAL phase19 SubfileType SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x00FF, 3,
            1, (uint32_t)d->camera_exif_subfile_type);
    if (has_imgw) /* DEVICE-HAL phase15 ImageWidth LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0100, 4,
                         1, d->camera_exif_image_width);
    if (has_imgl) /* ImageLength LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0101, 4,
                         1, d->camera_exif_image_length);
    if (has_bits) { /* BitsPerSample SHORT[count] */
        uint32_t bc = d->camera_exif_bits_count;
        if (bc <= 2)
            uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0102,
                3, bc, d->camera_exif_bits_per_sample[0] |
                (bc == 2 ? d->camera_exif_bits_per_sample[1] << 16
                         : 0));
        else {
            uint8_t bb[8]; uint32_t bi;
            for (bi = 0; bi < bc; bi++)
                uk_dv_exif_put16(bb + bi * 2,
                    (uint16_t)d->camera_exif_bits_per_sample[bi]);
            uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0102,
                3, bc, (uint32_t)uk_dv_exif_blob(t, &cursor, bb,
                                                 bc * 2));
        }
    }
    if (has_compression) /* Compression SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0103, 3,
            1, (uint32_t)d->camera_exif_compression);
    if (has_photometric) /* PhotometricInterpretation SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0106, 3,
            1, (uint32_t)d->camera_exif_photometric);
    if (has_thresholding) /* DEVICE-HAL phase18 Thresholding SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0107, 3,
            1, (uint32_t)d->camera_exif_thresholding);
    if (has_cell) { /* DEVICE-HAL phase19 CellWidth/CellLength */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0108, 3,
            1, d->camera_exif_cell_width);
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0109, 3,
            1, d->camera_exif_cell_length);
    }
    if (has_fillorder) /* FillOrder SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x010A, 3,
            1, (uint32_t)d->camera_exif_fill_order);
    if (has_docname) /* DEVICE-HAL phase17 DocumentName ASCII */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x010D, d->camera_exif_document_name);
    if (has_imgdesc) /* ImageDescription ASCII */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x010E, d->camera_exif_image_description);
    if (has_make)
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x010F, d->camera_exif_make);
    if (has_model)
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x0110, d->camera_exif_model);
    uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0112, 3, 1,
                     d->camera_exif_set ?
                     d->camera_exif_orientation : 1);
    if (has_samples) /* DEVICE-HAL phase15 SamplesPerPixel SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0115, 3,
            1, (uint32_t)d->camera_exif_samples_per_pixel);
    if (has_rows) /* DEVICE-HAL phase21 RowsPerStrip LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0116, 4,
            1, d->camera_exif_rows_per_strip);
    if (has_minsample) /* MinSampleValue SHORT[count] */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0118, d->camera_exif_min_sample,
            d->camera_exif_min_count);
    if (has_maxsample) /* MaxSampleValue SHORT[count] */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0119, d->camera_exif_max_sample,
            d->camera_exif_max_count);
    if (has_xres) /* DEVICE-HAL phase14 XResolution RATIONAL */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x011A, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_xres_num, d->camera_exif_xres_den));
    if (has_yres) /* YResolution RATIONAL */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x011B, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_yres_num, d->camera_exif_yres_den));
    if (has_planar) /* DEVICE-HAL phase16 tag 序: Planar 0x011C
                     * 在 YResolution 0x011B 后 (phase15 误序修正) */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x011C, 3,
            1, (uint32_t)d->camera_exif_planar_configuration);
    if (has_pagename) /* DEVICE-HAL phase18 PageName ASCII */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x011D, d->camera_exif_page_name);
    if (has_xpos) /* DEVICE-HAL phase19 XPosition RATIONAL */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x011E, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_x_position_num,
                d->camera_exif_x_position_den));
    if (has_ypos) /* YPosition RATIONAL */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x011F, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_y_position_num,
                d->camera_exif_y_position_den));
    if (has_grayunit) /* DEVICE-HAL phase19 GrayResponseUnit */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0122, 3,
            1, (uint32_t)d->camera_exif_gray_response_unit);
    if (has_graycurve) /* DEVICE-HAL phase20 GrayResponseCurve */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0123, d->camera_exif_gray_curve,
            d->camera_exif_gray_curve_count);
    if (has_t4) /* DEVICE-HAL phase21 T4Options LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0124, 4,
            1, (uint32_t)d->camera_exif_t4_options);
    if (has_t6) /* T6Options LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0125, 4,
            1, (uint32_t)d->camera_exif_t6_options);
    if (has_resunit) /* ResolutionUnit SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0128, 3,
            1, (uint32_t)d->camera_exif_resolution_unit);
    if (has_pagenum) /* DEVICE-HAL phase18 PageNumber SHORT[2] */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0129, 3, 2,
            d->camera_exif_page_number[0] |
            (d->camera_exif_page_number[1] << 16));
    if (has_transfer) /* DEVICE-HAL phase20 TransferFunction */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x012D, d->camera_exif_transfer_function,
            d->camera_exif_transfer_count);
    if (has_soft)
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x0131, d->camera_exif_software);
    if (has_dt)
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0132, 2,
            20, (uint32_t)uk_dv_exif_blob(
                t, &cursor, d->camera_exif_datetime, 20));
    if (has_artist) /* DEVICE-HAL phase14 Artist ASCII */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x013B, d->camera_exif_artist);
    if (has_hostcomp) /* DEVICE-HAL phase17 HostComputer ASCII */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x013C, d->camera_exif_host_computer);
    if (has_predictor) /* DEVICE-HAL phase19 Predictor SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x013D, 3,
            1, (uint32_t)d->camera_exif_predictor);
    if (has_whitepoint) /* WhitePoint RATIONAL[2] */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x013E, 5,
            2, (uint32_t)uk_dv_exif_rationals(t, &cursor,
                d->camera_exif_white_point_num,
                d->camera_exif_white_point_den, 2));
    if (has_chrom) /* PrimaryChromaticities RATIONAL[6] */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x013F, 5,
            6, (uint32_t)uk_dv_exif_rationals(t, &cursor,
                d->camera_exif_chromaticities_num,
                d->camera_exif_chromaticities_den, 6));
    if (has_colormap) /* DEVICE-HAL phase20 ColorMap SHORT[3n] */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0140, d->camera_exif_colormap,
            d->camera_exif_colormap_entries * 3);
    if (has_halftone) /* DEVICE-HAL phase18 HalftoneHints SHORT[2] */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0141, 3, 2,
            d->camera_exif_halftone_hints[0] |
            (d->camera_exif_halftone_hints[1] << 16));
    if (has_tile) { /* DEVICE-HAL phase21 TileWidth/Length LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0142, 4,
            1, d->camera_exif_tile_width);
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0143, 4,
            1, d->camera_exif_tile_length);
    }
    if (has_inkset) /* DEVICE-HAL phase19 InkSet SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x014C, 3,
            1, (uint32_t)d->camera_exif_ink_set);
    if (has_inknames) /* DEVICE-HAL phase21 InkNames ASCII */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x014D, d->camera_exif_ink_names);
    if (has_numinks) /* NumberOfInks SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x014E, 3,
            1, (uint32_t)d->camera_exif_number_of_inks);
    if (has_dotrange) /* DEVICE-HAL phase21 DotRange SHORT[2] */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0150, 3, 2,
            d->camera_exif_dot_range[0] |
            ((uint32_t)d->camera_exif_dot_range[1] << 16));
    if (has_targetprinter) /* TargetPrinter ASCII */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x0151, d->camera_exif_target_printer);
    if (has_extrasamples) /* DEVICE-HAL phase21 ExtraSamples */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0152, d->camera_exif_extra_samples,
            d->camera_exif_extra_count);
    if (has_samplefmt) /* DEVICE-HAL phase20 SampleFormat */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0153, d->camera_exif_sample_format,
            d->camera_exif_sample_format_count);
    if (has_smin) /* DEVICE-HAL phase22 SMinSampleValue DOUBLE */
        uk_dv_exif_doubles(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0154, d->camera_exif_smin_sample,
            d->camera_exif_smin_count);
    if (has_smax) /* SMaxSampleValue DOUBLE[count] */
        uk_dv_exif_doubles(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0155, d->camera_exif_smax_sample,
            d->camera_exif_smax_count);
    if (has_transferrange) /* TransferRange SHORT[6] */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0156, d->camera_exif_transfer_range, 6);
    if (has_clippath) { /* DEVICE-HAL phase23 ClipPath BYTE[len] */
        uint32_t cv = 0, ci;
        if (d->camera_exif_clip_path_len <= 4) {
            for (ci = 0; ci < d->camera_exif_clip_path_len; ci++)
                cv |= (uint32_t)d->camera_exif_clip_path[ci]
                      << (ci * 8); /* <=4B 内联值字段 */
        } else
            cv = (uint32_t)uk_dv_exif_blob(t, &cursor,
                d->camera_exif_clip_path,
                d->camera_exif_clip_path_len);
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0157, 1,
            d->camera_exif_clip_path_len, cv);
    }
    if (has_xclip) /* XClipPathUnits LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0158, 4,
            1, d->camera_exif_x_clip_units);
    if (has_yclip) /* YClipPathUnits LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0159, 4,
            1, d->camera_exif_y_clip_units);
    if (has_indexed) /* DEVICE-HAL phase22 Indexed SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x015A, 3,
            1, (uint32_t)d->camera_exif_indexed);
    if (has_opiproxy) /* OPIProxy ASCII */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x015F, d->camera_exif_opi_proxy);
    if (has_jpegproc) /* JPEGProc SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0200, 3,
            1, (uint32_t)d->camera_exif_jpeg_proc);
    if (has_jpegrestart) /* JPEGRestartInterval SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0203, 3,
            1, (uint32_t)d->camera_exif_jpeg_restart);
    if (has_predictors) /* JPEGLosslessPredictors SHORT[count] */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0205, d->camera_exif_lossless_predictors,
            d->camera_exif_predictor_count);
    if (has_pointtrans) /* JPEGPointTransforms SHORT[count] */
        uk_dv_exif_shorts(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0206, d->camera_exif_point_transforms,
            d->camera_exif_point_transform_count);
    if (has_ycbcrcoeff) /* YCbCrCoefficients RATIONAL[3] */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0211, 5,
            3, (uint32_t)uk_dv_exif_rationals(t, &cursor,
                d->camera_exif_ycbcr_coeff_num,
                d->camera_exif_ycbcr_coeff_den, 3));
    if (has_subsampling) /* DEVICE-HAL phase15 YCbCrSubSampling */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0212, 3, 2,
            d->camera_exif_ycbcr_subsampling[0] |
            (d->camera_exif_ycbcr_subsampling[1] << 16));
    if (has_ycbcrpos) /* YCbCrPositioning SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0213, 3,
            1, (uint32_t)d->camera_exif_ycbcr_positioning);
    if (has_refbw) /* ReferenceBlackWhite RATIONAL[6] */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0214, 5,
            6, (uint32_t)uk_dv_exif_rationals(t, &cursor,
                d->camera_exif_ref_bw_num,
                d->camera_exif_ref_bw_den, 6));
    if (has_xmlpacket) /* DEVICE-HAL phase20 XMLPacket BYTE[len] */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x02BC, 1,
            d->camera_exif_xml_packet_len,
            (uint32_t)uk_dv_exif_blob(t, &cursor,
                d->camera_exif_xml_packet,
                d->camera_exif_xml_packet_len));
    if (has_cfadim) /* DEVICE-HAL phase18 CFARepeatPatternDim */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x828D, 3, 2,
            d->camera_exif_cfa_repeat_dim[0] |
            (d->camera_exif_cfa_repeat_dim[1] << 16));
    if (has_battery) /* BatteryLevel RATIONAL */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x828F, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_battery_num,
                d->camera_exif_battery_den));
    if (has_copyright11) { /* DEVICE-HAL phase16 Copyright 双串 */
        uint8_t cb[128]; size_t pl =
            strlen(d->camera_exif_copyright_photographer);
        size_t el = strlen(d->camera_exif_copyright_editor);
        memcpy(cb, d->camera_exif_copyright_photographer, pl + 1);
        memcpy(cb + pl + 1, d->camera_exif_copyright_editor, el + 1);
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x8298, 2,
            (uint32_t)(pl + el + 2),
            (uint32_t)uk_dv_exif_blob(t, &cursor, cb, pl + el + 2));
    } else if (has_copyright) /* Copyright ASCII 单串旧面 */
        uk_dv_exif_ascii(t, &cursor, ifd0_off + 2 + i0++ * 12,
                         0x8298, d->camera_exif_copyright);
    uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x8769, 4, 1,
                     (uint32_t)exif_off);
    if (has_icc) /* DEVICE-HAL phase18 InterColorProfile UNDEFINED */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x8773, 7,
            d->camera_exif_intercolor_profile_len,
            (uint32_t)uk_dv_exif_blob(t, &cursor,
                d->camera_exif_intercolor_profile,
                d->camera_exif_intercolor_profile_len));
    if (has_gps_ifd)
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x8825, 4,
                         1, (uint32_t)gps_off);
    uk_dv_exif_put32(t + ifd0_off + 2 + (size_t)n0 * 12,
                     has_thumb ? (uint32_t)ifd1_off : 0);
    ie = 0;
    uk_dv_exif_put16(t + exif_off, ne);
    if (has_exp)
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x829A, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_exposure_num,
                d->camera_exif_exposure_den));
    if (has_fn)
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x829D, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_fnumber_num,
                d->camera_exif_fnumber_den));
    if (has_eprog) /* DEVICE-HAL phase8 ExposureProgram SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8822, 3,
                         1, (uint32_t)d->camera_exif_exposure_program);
    if (has_spectral) /* DEVICE-HAL phase17 SpectralSensitivity */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0x8824, d->camera_exif_spectral_sensitivity);
    if (has_iso)
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8827, 3,
                         1, d->camera_exif_iso > 65535u ?
                         65535u : d->camera_exif_iso);
    if (has_oecf) { /* DEVICE-HAL phase18 OECF UNDEFINED 结构化 */
        uint8_t ob[4 + 16 * 8]; uint32_t oi, ocells =
            d->camera_exif_oecf_columns *
            d->camera_exif_oecf_rows;
        uk_dv_exif_put16(ob, (uint16_t)d->camera_exif_oecf_columns);
        uk_dv_exif_put16(ob + 2, (uint16_t)d->camera_exif_oecf_rows);
        for (oi = 0; oi < ocells; oi++) {
            uk_dv_exif_put32(ob + 4 + oi * 8,
                (uint32_t)d->camera_exif_oecf_num[oi]);
            uk_dv_exif_put32(ob + 8 + oi * 8,
                (uint32_t)d->camera_exif_oecf_den[oi]);
        }
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8828, 7,
            4 + ocells * 8,
            (uint32_t)uk_dv_exif_blob(t, &cursor, ob,
                                      4 + ocells * 8));
    }
    if (has_senstype) /* DEVICE-HAL phase11 SensitivityType SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8830, 3,
            1, (uint32_t)d->camera_exif_sensitivity_type);
    if (has_sos) /* StandardOutputSensitivity LONG */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8831, 4,
                         1, d->camera_exif_std_output_sens);
    if (has_rei) /* RecommendedExposureIndex LONG */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8832, 4,
                         1, d->camera_exif_recommended_ei);
    if (has_isospeed) /* ISOSpeed LONG */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8833, 4,
                         1, d->camera_exif_iso_speed);
    if (has_isolat) { /* ISOSpeedLatitudeYYY/ZZZ LONG */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8834, 4,
                         1, d->camera_exif_iso_lat_yyy);
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x8835, 4,
                         1, d->camera_exif_iso_lat_zzz);
    }
    if (has_exifver) /* DEVICE-HAL phase10 ExifVersion UNDEFINED[4] */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9000, 7,
            4, uk_dv_exif_pack4(
                (const uint8_t *)d->camera_exif_version));
    if (has_dto) /* DEVICE-HAL phase7 DateTimeOriginal */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9003, 2,
            20, (uint32_t)uk_dv_exif_blob(
                t, &cursor, d->camera_exif_dt_original, 20));
    if (has_dtd) /* DEVICE-HAL phase12 DateTimeDigitized */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9004, 2,
            20, (uint32_t)uk_dv_exif_blob(
                t, &cursor, d->camera_exif_dt_digitized, 20));
    if (has_offset) /* DEVICE-HAL phase13 OffsetTime ASCII[7] */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9010, 2,
            7, (uint32_t)uk_dv_exif_blob(
                t, &cursor, d->camera_exif_offset_time, 7));
    if (has_off) /* OffsetTimeOriginal ASCII[7] 数据区 */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9011, 2,
            7, (uint32_t)uk_dv_exif_blob(
                t, &cursor, d->camera_exif_offset_original, 7));
    if (has_offd) /* DEVICE-HAL phase12 OffsetTimeDigitized */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9012, 2,
            7, (uint32_t)uk_dv_exif_blob(
                t, &cursor, d->camera_exif_offset_digitized, 7));
    if (has_components) { /* DEVICE-HAL phase10 ComponentsConfiguration */
        uint8_t cb[4]; int ci;
        for (ci = 0; ci < 4; ci++)
            cb[ci] = (uint8_t)d->camera_exif_components[ci];
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9101, 7,
                         4, uk_dv_exif_pack4(cb));
    }
    if (has_cbpp) /* DEVICE-HAL phase17 CompressedBitsPerPixel */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9102, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_compressed_bits_num,
                d->camera_exif_compressed_bits_den));
    if (has_shutter) /* DEVICE-HAL phase12 ShutterSpeedValue */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9201, 10,
            1, (uint32_t)uk_dv_exif_srational(t, &cursor,
                d->camera_exif_shutter_num,
                d->camera_exif_shutter_den));
    if (has_aperture) /* ApertureValue SRATIONAL */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9202, 10,
            1, (uint32_t)uk_dv_exif_srational(t, &cursor,
                d->camera_exif_aperture_num,
                d->camera_exif_aperture_den));
    if (has_brightness) /* BrightnessValue SRATIONAL */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9203, 10,
            1, (uint32_t)uk_dv_exif_srational(t, &cursor,
                d->camera_exif_brightness_num,
                d->camera_exif_brightness_den));
    if (has_bias) /* ExposureBiasValue SRATIONAL */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9204, 10,
            1, (uint32_t)uk_dv_exif_srational(t, &cursor,
                d->camera_exif_bias_num, d->camera_exif_bias_den));
    if (has_maxap) /* MaxApertureValue SRATIONAL */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9205, 10,
            1, (uint32_t)uk_dv_exif_srational(t, &cursor,
                d->camera_exif_max_aperture_num,
                d->camera_exif_max_aperture_den));
    if (has_subjdist) /* DEVICE-HAL phase11 SubjectDistance */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9206, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_subject_dist_num,
                d->camera_exif_subject_dist_den));
    if (has_meter) /* MeteringMode SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9207, 3,
                         1, (uint32_t)d->camera_exif_metering);
    if (has_light) /* DEVICE-HAL phase9 LightSource SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9208, 3,
                         1, (uint32_t)d->camera_exif_light_source);
    if (has_flash)
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9209, 3,
                         1, (uint32_t)d->camera_exif_flash);
    if (has_focal)
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x920A, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_focal_num,
                d->camera_exif_focal_den));
    if (has_imgnum) /* DEVICE-HAL phase24 ImageNumber LONG */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9211, 4,
            1, d->camera_exif_image_number);
    if (has_secclass) { /* SecurityClassification ASCII[2] 内联 */
        char sc[2] = {d->camera_exif_security_classification, 0};
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0x9212, sc);
    }
    if (has_imghist) /* ImageHistory ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0x9213, d->camera_exif_image_history);
    if (has_subjarea) { /* DEVICE-HAL phase11 SubjectArea SHORT[n] */
        uint32_t ac = d->camera_exif_subject_area_count;
        if (ac == 2)
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9214,
                3, 2, d->camera_exif_subject_area[0] |
                (d->camera_exif_subject_area[1] << 16));
        else {
            uint8_t ab[8]; uint32_t ai;
            for (ai = 0; ai < ac; ai++)
                uk_dv_exif_put16(ab + ai * 2,
                                 d->camera_exif_subject_area[ai]);
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9214,
                3, ac, (uint32_t)uk_dv_exif_blob(
                    t, &cursor, ab, ac * 2));
        }
    }
    if (has_stdid) /* DEVICE-HAL phase24 TIFF/EPStandardID BYTE[4] */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9216, 1,
            4, uk_dv_exif_pack4(d->camera_exif_standard_id));
    if (has_makernote) { /* DEVICE-HAL phase13 MakerNote UNDEFINED */
        uint32_t ml = d->camera_exif_maker_note_len;
        if (ml <= 4) {
            uint8_t mb[4] = {0, 0, 0, 0};
            memcpy(mb, d->camera_exif_maker_note, ml);
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x927C,
                             7, ml, uk_dv_exif_pack4(mb));
        } else
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x927C,
                7, ml, (uint32_t)uk_dv_exif_blob(
                    t, &cursor, d->camera_exif_maker_note, ml));
    }
    if (has_usercomment11) { /* DEVICE-HAL phase16 字符集面 */
        uint8_t ub[72]; uint32_t ul = d->camera_exif_user_comment_len;
        memcpy(ub, d->camera_exif_user_comment_charset ==
               UK_DV_EXIF_UC_UNICODE ? "UNICODE\0" :
               "JIS\0\0\0\0\0", 8);
        memcpy(ub + 8, d->camera_exif_user_comment_bytes, ul);
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x9286, 7,
            8 + ul, (uint32_t)uk_dv_exif_blob(t, &cursor, ub,
                                              8 + ul));
    } else if (has_usercomment) /* UserComment ASCII 旧面 */
        uk_dv_exif_undef_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                               0x9286, d->camera_exif_user_comment);
    if (has_subsec) /* DEVICE-HAL phase12 SubSecTime ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0x9290, d->camera_exif_subsec);
    if (has_subsec_o) /* SubSecTimeOriginal ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0x9291, d->camera_exif_subsec_original);
    if (has_subsec_d) /* SubSecTimeDigitized ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0x9292, d->camera_exif_subsec_digitized);
    if (has_flashpix) /* DEVICE-HAL phase10 FlashpixVersion */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA000, 7,
            4, uk_dv_exif_pack4(
                (const uint8_t *)d->camera_exif_flashpix_version));
    if (has_colorspace) /* ColorSpace SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA001, 3,
                         1, (uint32_t)d->camera_exif_color_space);
    uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA002, 4, 1, w);
    uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA003, 4, 1, h);
    if (has_related) /* DEVICE-HAL phase13 RelatedSoundFile ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0xA004, d->camera_exif_related_sound);
    if (has_flashenergy) /* DEVICE-HAL phase11 FlashEnergy */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA20B, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_flash_energy_num,
                d->camera_exif_flash_energy_den));
    if (has_sfr) { /* DEVICE-HAL phase19 SpatialFrequencyResponse
                    * UNDEFINED: SHORT 列/行+列名 NUL 终止+SRATIONAL */
        uint8_t sb[4 + 4 * 16 + 16 * 8]; size_t so = 4;
        uint32_t si, scells = d->camera_exif_sfr_columns *
                              d->camera_exif_sfr_rows;
        uk_dv_exif_put16(sb, (uint16_t)d->camera_exif_sfr_columns);
        uk_dv_exif_put16(sb + 2, (uint16_t)d->camera_exif_sfr_rows);
        for (si = 0; si < d->camera_exif_sfr_columns; si++) {
            size_t nl = strlen(d->camera_exif_sfr_names[si]) + 1;
            memcpy(sb + so, d->camera_exif_sfr_names[si], nl);
            so += nl;
        }
        for (si = 0; si < scells; si++) {
            uk_dv_exif_put32(sb + so,
                (uint32_t)d->camera_exif_sfr_num[si]);
            uk_dv_exif_put32(sb + so + 4,
                (uint32_t)d->camera_exif_sfr_den[si]);
            so += 8;
        }
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA20C, 7,
            (uint32_t)so,
            (uint32_t)uk_dv_exif_blob(t, &cursor, sb, so));
    }
    if (has_focalplane) { /* FocalPlaneX/YResolution + Unit */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA20E, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_focal_plane_x_num,
                d->camera_exif_focal_plane_x_den));
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA20F, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_focal_plane_y_num,
                d->camera_exif_focal_plane_y_den));
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA210, 3,
            1, (uint32_t)d->camera_exif_focal_plane_unit);
    }
    if (has_subjloc) /* DEVICE-HAL phase17 SubjectLocation */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA214, 3, 2,
            d->camera_exif_subject_location[0] |
            (d->camera_exif_subject_location[1] << 16));
    if (has_expidx) /* ExposureIndex RATIONAL */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA215, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_exposure_index_num,
                d->camera_exif_exposure_index_den));
    if (has_sensing) /* DEVICE-HAL phase8 SensingMethod SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA217, 3,
                         1, (uint32_t)d->camera_exif_sensing);
    if (has_filesource) /* DEVICE-HAL phase10 FileSource UNDEFINED */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA300, 7,
                         1, (uint32_t)d->camera_exif_file_source);
    if (has_scenetype) /* SceneType UNDEFINED */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA301, 7,
                         1, (uint32_t)d->camera_exif_scene_type);
    if (has_cfa) { /* DEVICE-HAL phase17 CFAPattern UNDEFINED:
                     * SHORT repeat_x/y + pattern 字节 (<=4 内联) */
        uint8_t fb[68]; uint32_t fl = 4 +
            d->camera_exif_cfa_repeat_x *
            d->camera_exif_cfa_repeat_y;
        uk_dv_exif_put16(fb, d->camera_exif_cfa_repeat_x);
        uk_dv_exif_put16(fb + 2, d->camera_exif_cfa_repeat_y);
        memcpy(fb + 4, d->camera_exif_cfa_pattern, fl - 4);
        if (fl <= 4)
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA302,
                             7, fl, uk_dv_exif_pack4(fb));
        else
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA302,
                7, fl, (uint32_t)uk_dv_exif_blob(t, &cursor, fb, fl));
    }
    if (has_custom) /* DEVICE-HAL phase9 CustomRendered SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA401, 3,
                         1, (uint32_t)d->camera_exif_custom_rendered);
    if (has_expmode) /* ExposureMode SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA402, 3,
                         1, (uint32_t)d->camera_exif_exposure_mode);
    if (has_wb) /* DEVICE-HAL phase7 WhiteBalance SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA403, 3,
                         1, (uint32_t)d->camera_exif_white_balance);
    if (has_dzoom) /* DEVICE-HAL phase9 DigitalZoomRatio */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA404, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_dzoom_num, d->camera_exif_dzoom_den));
    if (has_focal35) /* FocalLengthIn35mmFilm SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA405, 3,
                         1, d->camera_exif_focal_35mm);
    if (has_scene) /* DEVICE-HAL phase8 SceneCaptureType SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA406, 3,
                         1, (uint32_t)d->camera_exif_scene_capture);
    if (has_gain) /* DEVICE-HAL phase9 GainControl SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA407, 3,
                         1, (uint32_t)d->camera_exif_gain_control);
    if (has_contrast) /* Contrast SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA408, 3,
                         1, (uint32_t)d->camera_exif_contrast);
    if (has_sat) /* Saturation SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA409, 3,
                         1, (uint32_t)d->camera_exif_saturation);
    if (has_sharp) /* Sharpness SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA40A, 3,
                         1, (uint32_t)d->camera_exif_sharpness);
    if (has_devsetting) /* DEVICE-HAL phase10 DeviceSettingDescription */
        uk_dv_exif_undef_text(t, &cursor, exif_off + 2 + ie++ * 12,
                              0xA40B, d->camera_exif_device_setting);
    if (has_sdr) /* SubjectDistanceRange SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA40C, 3,
                         1, (uint32_t)d->camera_exif_subject_dist_range);
    if (has_uniqueid) /* DEVICE-HAL phase10 ImageUniqueID ASCII[33] */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0xA420, d->camera_exif_image_unique_id);
    if (has_owner) /* CameraOwnerName ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0xA430, d->camera_exif_camera_owner);
    if (has_bodyserial) /* BodySerialNumber ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0xA431, d->camera_exif_body_serial);
    if (has_lensspec) { /* LensSpecification RATIONAL[4] */
        uint8_t lb[32]; int li;
        for (li = 0; li < 4; li++) {
            uk_dv_exif_put32(lb + li * 8,
                             d->camera_exif_lens_spec_num[li]);
            uk_dv_exif_put32(lb + li * 8 + 4,
                             d->camera_exif_lens_spec_den[li]);
        }
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA432, 5,
            4, (uint32_t)uk_dv_exif_blob(t, &cursor, lb, 32));
    }
    if (has_lensmake) /* LensMake ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0xA433, d->camera_exif_lens_make);
    if (has_lensmodel) /* LensModel ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0xA434, d->camera_exif_lens_model);
    if (has_lensserial) /* LensSerialNumber ASCII */
        uk_dv_exif_ascii(t, &cursor, exif_off + 2 + ie++ * 12,
                         0xA435, d->camera_exif_lens_serial);
    if (has_composite) /* DEVICE-HAL phase11 CompositeImage SHORT */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA460, 3,
            1, (uint32_t)d->camera_exif_composite_image);
    if (has_srcimg) /* DEVICE-HAL phase13 SourceImageNumber SHORT[2] */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA461, 3, 2,
            d->camera_exif_source_image_number[0] |
            (d->camera_exif_source_image_number[1] << 16));
    if (has_srcexp) { /* DEVICE-HAL phase15 SourceExposureTimes
                       * UNDEFINED 原始字节 (<=4 内联) */
        uint32_t sl = d->camera_exif_source_exp_times_len;
        if (sl <= 4)
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA462,
                7, sl, uk_dv_exif_pack4(
                    d->camera_exif_source_exp_times));
        else
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA462,
                7, sl, (uint32_t)uk_dv_exif_blob(t, &cursor,
                    d->camera_exif_source_exp_times, sl));
    }
    if (has_gamma) /* Gamma RATIONAL */
        uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0xA500, 5,
            1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                d->camera_exif_gamma_num, d->camera_exif_gamma_den));
    uk_dv_exif_put32(t + exif_off + 2 + (size_t)ne * 12, 0);
    if (has_gps_ifd) {
        uint32_t alt = d->camera_exif_gps_alt_mm < 0 ?
            (uint32_t)-d->camera_exif_gps_alt_mm :
            (uint32_t)d->camera_exif_gps_alt_mm;
        ig = 0;
        uk_dv_exif_put16(t + gps_off, ng);
        /* GPSVersionID 2.3.0.0 BYTE[4] 内联 */
        uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0000, 1, 4,
                         0x00000302u);
        if (has_gps) {
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0001,
                2, 2, d->camera_exif_gps_lat_e6 < 0 ?
                (uint32_t)'S' : (uint32_t)'N');
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0002,
                5, 3, (uint32_t)uk_dv_exif_dms(t, &cursor,
                                         d->camera_exif_gps_lat_e6));
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0003,
                2, 2, d->camera_exif_gps_lon_e6 < 0 ?
                (uint32_t)'W' : (uint32_t)'E');
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0004,
                5, 3, (uint32_t)uk_dv_exif_dms(t, &cursor,
                                         d->camera_exif_gps_lon_e6));
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0005,
                1, 1, d->camera_exif_gps_alt_mm < 0 ? 1u : 0u);
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0006,
                5, 1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                                                    alt, 1000));
        }
        if (has_gtime) { /* DEVICE-HAL phase7 GPSTimeStamp UTC */
            uint8_t b[24];
            uk_dv_exif_put32(b, d->camera_exif_gps_hour);
            uk_dv_exif_put32(b + 4, 1);
            uk_dv_exif_put32(b + 8, d->camera_exif_gps_minute);
            uk_dv_exif_put32(b + 12, 1);
            uk_dv_exif_put32(b + 16, d->camera_exif_gps_second_num);
            uk_dv_exif_put32(b + 20, d->camera_exif_gps_second_den);
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0007,
                5, 3, (uint32_t)uk_dv_exif_blob(t, &cursor, b, 24));
        }
        if (has_gspeed) { /* GPSSpeedRef ASCII[2] + GPSSpeed */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x000C,
                2, 2, (uint32_t)(uint8_t)
                d->camera_exif_gps_speed_ref);
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x000D,
                5, 1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                    d->camera_exif_gps_speed_num,
                    d->camera_exif_gps_speed_den));
        }
        if (has_gtrack) { /* DEVICE-HAL phase8 GPSTrackRef+Track */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x000E,
                2, 2, (uint32_t)(uint8_t)
                d->camera_exif_gps_track_ref);
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x000F,
                5, 1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                    d->camera_exif_gps_track_x100, 100));
        }
        if (has_gdir) { /* GPSImgDirectionRef + Direction 度 */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0010,
                2, 2, (uint32_t)(uint8_t)
                d->camera_exif_gps_direction_ref);
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0011,
                5, 1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                    d->camera_exif_gps_direction_x100, 100));
        }
        if (has_gdatum) /* DEVICE-HAL phase9 GPSMapDatum ASCII */
            uk_dv_exif_ascii(t, &cursor, gps_off + 2 + ig++ * 12,
                             0x0012, d->camera_exif_gps_map_datum);
        if (has_gdest) { /* DEVICE-HAL phase8 GPSDestLat/Lon */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0013,
                2, 2, d->camera_exif_gps_dest_lat_e6 < 0 ?
                (uint32_t)'S' : (uint32_t)'N');
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0014,
                5, 3, (uint32_t)uk_dv_exif_dms(t, &cursor,
                    d->camera_exif_gps_dest_lat_e6));
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0015,
                2, 2, d->camera_exif_gps_dest_lon_e6 < 0 ?
                (uint32_t)'W' : (uint32_t)'E');
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0016,
                5, 3, (uint32_t)uk_dv_exif_dms(t, &cursor,
                    d->camera_exif_gps_dest_lon_e6));
        }
        if (has_gbearing) { /* GPSDestBearingRef + Bearing 度 */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0017,
                2, 2, (uint32_t)(uint8_t)
                d->camera_exif_gps_dest_bearing_ref);
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0018,
                5, 1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                    d->camera_exif_gps_dest_bearing_x100, 100));
        }
        if (has_gdist) { /* GPSDestDistanceRef + Distance */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x0019,
                2, 2, (uint32_t)(uint8_t)
                d->camera_exif_gps_dest_distance_ref);
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x001A,
                5, 1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                    d->camera_exif_gps_dest_distance_num,
                    d->camera_exif_gps_dest_distance_den));
        }
        if (has_gproc) /* DEVICE-HAL phase9 GPSProcessingMethod */
            uk_dv_exif_undef_ascii(t, &cursor,
                gps_off + 2 + ig++ * 12, 0x001B,
                d->camera_exif_gps_processing);
        if (has_garea) /* GPSAreaInformation UNDEFINED */
            uk_dv_exif_undef_ascii(t, &cursor,
                gps_off + 2 + ig++ * 12, 0x001C,
                d->camera_exif_gps_area);
        if (has_gdate) /* GPSDateStamp ASCII[11] */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x001D,
                2, 11, (uint32_t)uk_dv_exif_blob(t, &cursor,
                    d->camera_exif_gps_date, 11));
        if (has_gdiff) /* DEVICE-HAL phase9 GPSDifferential */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x001E,
                3, 1, (uint32_t)d->camera_exif_gps_differential);
        if (has_ghpos) /* GPSHPositioningError RATIONAL 米 */
            uk_dv_exif_entry(t + gps_off + 2 + ig++ * 12, 0x001F,
                5, 1, (uint32_t)uk_dv_exif_rational(t, &cursor,
                    d->camera_exif_gps_hpos_num,
                    d->camera_exif_gps_hpos_den));
        uk_dv_exif_put32(t + gps_off + 2 + (size_t)ng * 12, 0);
    }
    if (has_thumb) {
        thumb_off = (cursor + 1) & ~(size_t)1;
        uk_dv_exif_put16(t + ifd1_off, 3);
        uk_dv_exif_entry(t + ifd1_off + 2, 0x0103, 3, 1, 6);
        uk_dv_exif_entry(t + ifd1_off + 14, 0x0201, 4, 1,
                         (uint32_t)thumb_off);
        uk_dv_exif_entry(t + ifd1_off + 26, 0x0202, 4, 1,
                         (uint32_t)thumb_len);
        uk_dv_exif_put32(t + ifd1_off + 38, 0);
        memcpy(t + thumb_off, thumb, (size_t)thumb_len);
        cursor = thumb_off + (size_t)thumb_len;
    }
    free(thumb);
    *out_len = cursor + 6;
    return buf;
}
int uk_dv_camera_set_jpeg_metadata(uk_dv *d, uint32_t cam_id,
                                   uint32_t orientation,
                                   uint32_t thumbnail_width,
                                   uint32_t thumbnail_height,
                                   const char *datetime) {
    int e;
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    if (orientation < 1 || orientation > 8) return -UK_DV_ERANGE;
    if ((thumbnail_width == 0) != (thumbnail_height == 0) ||
        (thumbnail_width &&
         (thumbnail_width < 16 || thumbnail_width > 256 ||
          thumbnail_height < 16 || thumbnail_height > 256)))
        return -UK_DV_ERANGE;
    if (datetime) {
        int i, mo, dy, hh, mi, ss;
        if (strlen(datetime) != 19 || datetime[4] != ':' ||
            datetime[7] != ':' || datetime[10] != ' ' ||
            datetime[13] != ':' || datetime[16] != ':')
            return -UK_DV_EINVAL;
        for (i = 0; i < 19; i++) {
            if (i == 4 || i == 7 || i == 10 || i == 13 || i == 16)
                continue;
            if (datetime[i] < '0' || datetime[i] > '9')
                return -UK_DV_EINVAL;
        }
        mo = (datetime[5] - '0') * 10 + datetime[6] - '0';
        dy = (datetime[8] - '0') * 10 + datetime[9] - '0';
        hh = (datetime[11] - '0') * 10 + datetime[12] - '0';
        mi = (datetime[14] - '0') * 10 + datetime[15] - '0';
        ss = (datetime[17] - '0') * 10 + datetime[18] - '0';
        if (mo < 1 || mo > 12 || dy < 1 || dy > 31 || hh > 23 ||
            mi > 59 || ss > 60) return -UK_DV_ERANGE;
    }
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_set = 1;
    d->camera_exif_orientation = orientation;
    d->camera_exif_thumb_w = thumbnail_width;
    d->camera_exif_thumb_h = thumbnail_height;
    if (datetime) memcpy(d->camera_exif_datetime, datetime, 20);
    else d->camera_exif_datetime[0] = 0;
    d->camera_exif_frames = 0;
    return 0;
}
int uk_dv_camera_get_jpeg_metadata(uk_dv *d, uint32_t cam_id,
                                   uk_dv_camera_jpeg_metadata *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    open = d->camera_open == (int32_t)cam_id;
    out->set = open && d->camera_exif_set;
    out->orientation = out->set ? d->camera_exif_orientation : 0;
    out->thumbnail_width = out->set ? d->camera_exif_thumb_w : 0;
    out->thumbnail_height = out->set ? d->camera_exif_thumb_h : 0;
    if (out->set) memcpy(out->datetime, d->camera_exif_datetime, 20);
    else out->datetime[0] = 0;
    out->exif_frames = out->set ? d->camera_exif_frames : 0;
    return 0;
}
int uk_dv_camera_clear_jpeg_metadata(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    d->camera_exif_set = 0; d->camera_exif_orientation = 0;
    d->camera_exif_thumb_w = 0; d->camera_exif_thumb_h = 0;
    d->camera_exif_datetime[0] = 0; d->camera_exif_frames = 0;
    return 0;
}
/* DEVICE-HAL phase6: 扩展标签字符串校验 (可打印 ASCII, NUL
 * 须在 32B 内; 空串=缺席) */
static int uk_dv_exif_ext_str_ok(const char *s) {
    size_t i;
    for (i = 0; i < 32; i++) {
        if (!s[i]) return 1;
        if (s[i] < 0x20 || s[i] > 0x7E) return 0;
    }
    return 0; /* 无 NUL 超长 */
}
int uk_dv_camera_set_exif_ext(uk_dv *d, uint32_t cam_id,
                              const uk_dv_camera_exif_ext *in) {
    int e, any;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (!uk_dv_exif_ext_str_ok(in->make) ||
        !uk_dv_exif_ext_str_ok(in->model) ||
        !uk_dv_exif_ext_str_ok(in->software))
        return -UK_DV_EINVAL;
    if ((in->exposure_num == 0) != (in->exposure_den == 0) ||
        (in->fnumber_num == 0) != (in->fnumber_den == 0) ||
        (in->focal_num == 0) != (in->focal_den == 0))
        return -UK_DV_EINVAL;
    if (in->iso > 65535u || in->flash < -1 || in->flash > 255)
        return -UK_DV_ERANGE;
    if (in->has_gps) {
        if (in->gps_lat_e6 < -90000000 || in->gps_lat_e6 > 90000000 ||
            in->gps_lon_e6 < -180000000 ||
            in->gps_lon_e6 > 180000000 ||
            in->gps_alt_mm < -10000000 || in->gps_alt_mm > 10000000)
            return -UK_DV_ERANGE;
    } else if (in->gps_lat_e6 || in->gps_lon_e6 || in->gps_alt_mm)
        return -UK_DV_EINVAL;
    any = in->make[0] || in->model[0] || in->software[0] ||
          in->exposure_den || in->fnumber_den || in->focal_den ||
          in->iso || in->flash >= 0 || in->has_gps;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext_set = 1;
    memcpy(d->camera_exif_make, in->make, 32);
    memcpy(d->camera_exif_model, in->model, 32);
    memcpy(d->camera_exif_software, in->software, 32);
    d->camera_exif_exposure_num = in->exposure_num;
    d->camera_exif_exposure_den = in->exposure_den;
    d->camera_exif_fnumber_num = in->fnumber_num;
    d->camera_exif_fnumber_den = in->fnumber_den;
    d->camera_exif_focal_num = in->focal_num;
    d->camera_exif_focal_den = in->focal_den;
    d->camera_exif_iso = in->iso;
    d->camera_exif_flash = in->flash;
    d->camera_exif_has_gps = in->has_gps;
    d->camera_exif_gps_lat_e6 = in->gps_lat_e6;
    d->camera_exif_gps_lon_e6 = in->gps_lon_e6;
    d->camera_exif_gps_alt_mm = in->gps_alt_mm;
    d->camera_exif_ext_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext(uk_dv *d, uint32_t cam_id,
                              uk_dv_camera_exif_ext *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->flash = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext_set) return 0;
    out->set = 1;
    memcpy(out->make, d->camera_exif_make, 32);
    memcpy(out->model, d->camera_exif_model, 32);
    memcpy(out->software, d->camera_exif_software, 32);
    out->exposure_num = d->camera_exif_exposure_num;
    out->exposure_den = d->camera_exif_exposure_den;
    out->fnumber_num = d->camera_exif_fnumber_num;
    out->fnumber_den = d->camera_exif_fnumber_den;
    out->focal_num = d->camera_exif_focal_num;
    out->focal_den = d->camera_exif_focal_den;
    out->iso = d->camera_exif_iso;
    out->flash = d->camera_exif_flash;
    out->has_gps = d->camera_exif_has_gps;
    out->gps_lat_e6 = d->camera_exif_gps_lat_e6;
    out->gps_lon_e6 = d->camera_exif_gps_lon_e6;
    out->gps_alt_mm = d->camera_exif_gps_alt_mm;
    out->exif_frames = d->camera_exif_ext_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    d->camera_exif_ext_set = 0;
    d->camera_exif_make[0] = 0; d->camera_exif_model[0] = 0;
    d->camera_exif_software[0] = 0;
    d->camera_exif_exposure_num = d->camera_exif_exposure_den = 0;
    d->camera_exif_fnumber_num = d->camera_exif_fnumber_den = 0;
    d->camera_exif_focal_num = d->camera_exif_focal_den = 0;
    d->camera_exif_iso = 0; d->camera_exif_flash = -1;
    d->camera_exif_has_gps = 0;
    d->camera_exif_gps_lat_e6 = d->camera_exif_gps_lon_e6 = 0;
    d->camera_exif_gps_alt_mm = 0; d->camera_exif_ext_frames = 0;
    return 0;
}
/* DEVICE-HAL phase7: 日期/时间串校验 (空串=缺席; 格式错
 * -EINVAL, 字段越界 -ERANGE, 与 phase5 datetime 同口径) */
static int uk_dv_exif_dt_ok(const char *s, size_t bufsz, int with_time) {
    size_t len = with_time ? 19 : 10, i;
    int mo, dy;
    if (!s[0]) return 0;
    for (i = 0; i < bufsz && s[i]; i++) ;
    if (i != len) return -UK_DV_EINVAL;
    if (s[4] != ':' || s[7] != ':' ||
        (with_time && (s[10] != ' ' || s[13] != ':' || s[16] != ':')))
        return -UK_DV_EINVAL;
    for (i = 0; i < len; i++) {
        if (i == 4 || i == 7 || i == 10 || i == 13 || i == 16)
            continue;
        if (s[i] < '0' || s[i] > '9') return -UK_DV_EINVAL;
    }
    mo = (s[5] - '0') * 10 + s[6] - '0';
    dy = (s[8] - '0') * 10 + s[9] - '0';
    if (mo < 1 || mo > 12 || dy < 1 || dy > 31)
        return -UK_DV_ERANGE;
    if (with_time) {
        int hh = (s[11] - '0') * 10 + s[12] - '0';
        int mi = (s[14] - '0') * 10 + s[15] - '0';
        int ss = (s[17] - '0') * 10 + s[18] - '0';
        if (hh > 23 || mi > 59 || ss > 60) return -UK_DV_ERANGE;
    }
    return 0;
}
int uk_dv_camera_set_exif_ext2(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext2 *in) {
    int e, any, r;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    r = uk_dv_exif_dt_ok(in->datetime_original, 20, 1);
    if (r) return r;
    r = uk_dv_exif_dt_ok(in->gps_date, 12, 0);
    if (r) return r;
    if (in->offset_time_original[0]) {
        const char *s = in->offset_time_original;
        int hh, mi, i;
        for (i = 0; i < 8 && s[i]; i++) ;
        if (i != 6 || (s[0] != '+' && s[0] != '-') || s[3] != ':' ||
            s[1] < '0' || s[1] > '9' || s[2] < '0' || s[2] > '9' ||
            s[4] < '0' || s[4] > '9' || s[5] < '0' || s[5] > '9')
            return -UK_DV_EINVAL;
        hh = (s[1] - '0') * 10 + s[2] - '0';
        mi = (s[4] - '0') * 10 + s[5] - '0';
        if (hh > 14 || mi > 59 || (hh == 14 && mi))
            return -UK_DV_ERANGE;
    }
    if (in->metering_mode < -1 ||
        (in->metering_mode > 6 && in->metering_mode != 255))
        return -UK_DV_ERANGE;
    if (in->white_balance < -1 || in->white_balance > 1)
        return -UK_DV_ERANGE;
    if (in->has_gps_time) {
        if (in->gps_hour > 23 || in->gps_minute > 59 ||
            !in->gps_second_den ||
            in->gps_second_num >= 60u * in->gps_second_den)
            return -UK_DV_ERANGE;
    } else if (in->gps_hour || in->gps_minute ||
               in->gps_second_num || in->gps_second_den)
        return -UK_DV_EINVAL;
    if (in->gps_speed_ref) {
        if (in->gps_speed_ref != 'K' && in->gps_speed_ref != 'M' &&
            in->gps_speed_ref != 'N')
            return -UK_DV_EINVAL;
        if (!in->gps_speed_den) return -UK_DV_EINVAL;
    } else if (in->gps_speed_num || in->gps_speed_den)
        return -UK_DV_EINVAL;
    if (in->gps_direction_ref) {
        if (in->gps_direction_ref != 'T' &&
            in->gps_direction_ref != 'M')
            return -UK_DV_EINVAL;
        if (in->gps_direction_deg_x100 >= 36000u)
            return -UK_DV_ERANGE;
    } else if (in->gps_direction_deg_x100)
        return -UK_DV_EINVAL;
    any = in->datetime_original[0] || in->offset_time_original[0] ||
          in->metering_mode >= 0 || in->white_balance >= 0 ||
          in->has_gps_time || in->gps_date[0] ||
          in->gps_speed_ref || in->gps_direction_ref;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext2_set = 1;
    memcpy(d->camera_exif_dt_original, in->datetime_original, 20);
    memcpy(d->camera_exif_offset_original,
           in->offset_time_original, 8);
    d->camera_exif_metering = in->metering_mode;
    d->camera_exif_white_balance = in->white_balance;
    d->camera_exif_has_gps_time = in->has_gps_time;
    d->camera_exif_gps_hour = in->gps_hour;
    d->camera_exif_gps_minute = in->gps_minute;
    d->camera_exif_gps_second_num = in->gps_second_num;
    d->camera_exif_gps_second_den = in->gps_second_den;
    memcpy(d->camera_exif_gps_date, in->gps_date, 12);
    d->camera_exif_gps_speed_ref = in->gps_speed_ref;
    d->camera_exif_gps_speed_num = in->gps_speed_num;
    d->camera_exif_gps_speed_den = in->gps_speed_den;
    d->camera_exif_gps_direction_ref = in->gps_direction_ref;
    d->camera_exif_gps_direction_x100 =
        in->gps_direction_deg_x100;
    d->camera_exif_ext2_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext2(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext2 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->metering_mode = -1; out->white_balance = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext2_set) return 0;
    out->set = 1;
    memcpy(out->datetime_original, d->camera_exif_dt_original, 20);
    memcpy(out->offset_time_original,
           d->camera_exif_offset_original, 8);
    out->metering_mode = d->camera_exif_metering;
    out->white_balance = d->camera_exif_white_balance;
    out->has_gps_time = d->camera_exif_has_gps_time;
    out->gps_hour = d->camera_exif_gps_hour;
    out->gps_minute = d->camera_exif_gps_minute;
    out->gps_second_num = d->camera_exif_gps_second_num;
    out->gps_second_den = d->camera_exif_gps_second_den;
    memcpy(out->gps_date, d->camera_exif_gps_date, 12);
    out->gps_speed_ref = d->camera_exif_gps_speed_ref;
    out->gps_speed_num = d->camera_exif_gps_speed_num;
    out->gps_speed_den = d->camera_exif_gps_speed_den;
    out->gps_direction_ref = d->camera_exif_gps_direction_ref;
    out->gps_direction_deg_x100 = d->camera_exif_gps_direction_x100;
    out->exif_frames = d->camera_exif_ext2_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext2(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext2_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase8: 方位形校验 (ref 0=缺席须度为 0; 否则
 * 'T'/'M' + 度*100 0..35999) */
static int uk_dv_exif_bearing_ok(char ref, uint32_t deg_x100) {
    if (ref) {
        if (ref != 'T' && ref != 'M') return -UK_DV_EINVAL;
        if (deg_x100 >= 36000u) return -UK_DV_ERANGE;
    } else if (deg_x100) return -UK_DV_EINVAL;
    return 0;
}
int uk_dv_camera_set_exif_ext3(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext3 *in) {
    int e, any, r;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->exposure_program < -1 || in->exposure_program > 8)
        return -UK_DV_ERANGE;
    if (in->sensing_method < -1 || in->sensing_method == 0 ||
        in->sensing_method == 6 || in->sensing_method > 8)
        return -UK_DV_ERANGE;
    if (in->scene_capture_type < -1 || in->scene_capture_type > 3)
        return -UK_DV_ERANGE;
    r = uk_dv_exif_bearing_ok(in->gps_track_ref,
                              in->gps_track_deg_x100);
    if (r) return r;
    r = uk_dv_exif_bearing_ok(in->gps_dest_bearing_ref,
                              in->gps_dest_bearing_deg_x100);
    if (r) return r;
    if (in->has_gps_dest) {
        if (in->gps_dest_lat_e6 < -90000000 ||
            in->gps_dest_lat_e6 > 90000000 ||
            in->gps_dest_lon_e6 < -180000000 ||
            in->gps_dest_lon_e6 > 180000000)
            return -UK_DV_ERANGE;
    } else if (in->gps_dest_lat_e6 || in->gps_dest_lon_e6)
        return -UK_DV_EINVAL;
    if (in->gps_dest_distance_ref) {
        if (in->gps_dest_distance_ref != 'K' &&
            in->gps_dest_distance_ref != 'M' &&
            in->gps_dest_distance_ref != 'N')
            return -UK_DV_EINVAL;
        if (!in->gps_dest_distance_den) return -UK_DV_EINVAL;
    } else if (in->gps_dest_distance_num ||
               in->gps_dest_distance_den)
        return -UK_DV_EINVAL;
    any = in->exposure_program >= 0 || in->sensing_method >= 0 ||
          in->scene_capture_type >= 0 || in->gps_track_ref ||
          in->has_gps_dest || in->gps_dest_bearing_ref ||
          in->gps_dest_distance_ref;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext3_set = 1;
    d->camera_exif_exposure_program = in->exposure_program;
    d->camera_exif_sensing = in->sensing_method;
    d->camera_exif_scene_capture = in->scene_capture_type;
    d->camera_exif_gps_track_ref = in->gps_track_ref;
    d->camera_exif_gps_track_x100 = in->gps_track_deg_x100;
    d->camera_exif_has_gps_dest = in->has_gps_dest;
    d->camera_exif_gps_dest_lat_e6 = in->gps_dest_lat_e6;
    d->camera_exif_gps_dest_lon_e6 = in->gps_dest_lon_e6;
    d->camera_exif_gps_dest_bearing_ref =
        in->gps_dest_bearing_ref;
    d->camera_exif_gps_dest_bearing_x100 =
        in->gps_dest_bearing_deg_x100;
    d->camera_exif_gps_dest_distance_ref =
        in->gps_dest_distance_ref;
    d->camera_exif_gps_dest_distance_num =
        in->gps_dest_distance_num;
    d->camera_exif_gps_dest_distance_den =
        in->gps_dest_distance_den;
    d->camera_exif_ext3_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext3(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext3 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->exposure_program = -1; out->sensing_method = -1;
    out->scene_capture_type = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext3_set) return 0;
    out->set = 1;
    out->exposure_program = d->camera_exif_exposure_program;
    out->sensing_method = d->camera_exif_sensing;
    out->scene_capture_type = d->camera_exif_scene_capture;
    out->gps_track_ref = d->camera_exif_gps_track_ref;
    out->gps_track_deg_x100 = d->camera_exif_gps_track_x100;
    out->has_gps_dest = d->camera_exif_has_gps_dest;
    out->gps_dest_lat_e6 = d->camera_exif_gps_dest_lat_e6;
    out->gps_dest_lon_e6 = d->camera_exif_gps_dest_lon_e6;
    out->gps_dest_bearing_ref = d->camera_exif_gps_dest_bearing_ref;
    out->gps_dest_bearing_deg_x100 =
        d->camera_exif_gps_dest_bearing_x100;
    out->gps_dest_distance_ref =
        d->camera_exif_gps_dest_distance_ref;
    out->gps_dest_distance_num =
        d->camera_exif_gps_dest_distance_num;
    out->gps_dest_distance_den =
        d->camera_exif_gps_dest_distance_den;
    out->exif_frames = d->camera_exif_ext3_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext3(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext3_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase9: LightSource 枚举集校验 */
static int uk_dv_exif_light_ok(int32_t v) {
    return v == -1 || (v >= 0 && v <= 4) || (v >= 9 && v <= 15) ||
           (v >= 17 && v <= 24) || v == 255;
}
int uk_dv_camera_set_exif_ext4(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext4 *in) {
    int e, any;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (!uk_dv_exif_light_ok(in->light_source) ||
        in->custom_rendered < -1 || in->custom_rendered > 1 ||
        in->exposure_mode < -1 || in->exposure_mode > 2 ||
        in->gain_control < -1 || in->gain_control > 4 ||
        in->contrast < -1 || in->contrast > 2 ||
        in->saturation < -1 || in->saturation > 2 ||
        in->sharpness < -1 || in->sharpness > 2 ||
        in->subject_distance_range < -1 ||
        in->subject_distance_range > 3 ||
        in->gps_differential < -1 || in->gps_differential > 1)
        return -UK_DV_ERANGE;
    if (in->focal_35mm > 65535u) return -UK_DV_ERANGE;
    if ((in->digital_zoom_num == 0) != (in->digital_zoom_den == 0))
        return -UK_DV_EINVAL;
    if (!uk_dv_exif_ext_str_ok(in->gps_map_datum) ||
        !uk_dv_exif_ext_str_ok(in->gps_processing_method) ||
        !uk_dv_exif_ext_str_ok(in->gps_area_information))
        return -UK_DV_EINVAL;
    if (!in->gps_hpos_error_den && in->gps_hpos_error_num)
        return -UK_DV_EINVAL;
    any = in->light_source >= 0 || in->custom_rendered >= 0 ||
          in->exposure_mode >= 0 || in->digital_zoom_den ||
          in->focal_35mm || in->gain_control >= 0 ||
          in->contrast >= 0 || in->saturation >= 0 ||
          in->sharpness >= 0 || in->subject_distance_range >= 0 ||
          in->gps_map_datum[0] || in->gps_processing_method[0] ||
          in->gps_area_information[0] ||
          in->gps_differential >= 0 || in->gps_hpos_error_den;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext4_set = 1;
    d->camera_exif_light_source = in->light_source;
    d->camera_exif_custom_rendered = in->custom_rendered;
    d->camera_exif_exposure_mode = in->exposure_mode;
    d->camera_exif_dzoom_num = in->digital_zoom_num;
    d->camera_exif_dzoom_den = in->digital_zoom_den;
    d->camera_exif_focal_35mm = in->focal_35mm;
    d->camera_exif_gain_control = in->gain_control;
    d->camera_exif_contrast = in->contrast;
    d->camera_exif_saturation = in->saturation;
    d->camera_exif_sharpness = in->sharpness;
    d->camera_exif_subject_dist_range =
        in->subject_distance_range;
    memcpy(d->camera_exif_gps_map_datum, in->gps_map_datum, 32);
    memcpy(d->camera_exif_gps_processing,
           in->gps_processing_method, 32);
    memcpy(d->camera_exif_gps_area, in->gps_area_information, 32);
    d->camera_exif_gps_differential = in->gps_differential;
    d->camera_exif_gps_hpos_num = in->gps_hpos_error_num;
    d->camera_exif_gps_hpos_den = in->gps_hpos_error_den;
    d->camera_exif_ext4_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext4(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext4 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->light_source = -1; out->custom_rendered = -1;
    out->exposure_mode = -1; out->gain_control = -1;
    out->contrast = -1; out->saturation = -1;
    out->sharpness = -1; out->subject_distance_range = -1;
    out->gps_differential = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext4_set) return 0;
    out->set = 1;
    out->light_source = d->camera_exif_light_source;
    out->custom_rendered = d->camera_exif_custom_rendered;
    out->exposure_mode = d->camera_exif_exposure_mode;
    out->digital_zoom_num = d->camera_exif_dzoom_num;
    out->digital_zoom_den = d->camera_exif_dzoom_den;
    out->focal_35mm = d->camera_exif_focal_35mm;
    out->gain_control = d->camera_exif_gain_control;
    out->contrast = d->camera_exif_contrast;
    out->saturation = d->camera_exif_saturation;
    out->sharpness = d->camera_exif_sharpness;
    out->subject_distance_range =
        d->camera_exif_subject_dist_range;
    memcpy(out->gps_map_datum, d->camera_exif_gps_map_datum, 32);
    memcpy(out->gps_processing_method,
           d->camera_exif_gps_processing, 32);
    memcpy(out->gps_area_information, d->camera_exif_gps_area, 32);
    out->gps_differential = d->camera_exif_gps_differential;
    out->gps_hpos_error_num = d->camera_exif_gps_hpos_num;
    out->gps_hpos_error_den = d->camera_exif_gps_hpos_den;
    out->exif_frames = d->camera_exif_ext4_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext4(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext4_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase10: 版本串校验 (空串=缺席, 否则恰 4 位数字) */
static int uk_dv_exif_version_ok(const char *s) {
    int i;
    if (!s[0]) return 1;
    for (i = 0; i < 4; i++)
        if (s[i] < '0' || s[i] > '9') return 0;
    return s[4] == 0;
}
int uk_dv_camera_set_exif_ext5(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext5 *in) {
    int e, any, i, j, comp_any = 0, comp_absent = 0;
    int spec_any = 0, spec_absent = 0;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (!uk_dv_exif_version_ok(in->exif_version) ||
        !uk_dv_exif_version_ok(in->flashpix_version))
        return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) {
        if (in->components[i] == -1) comp_absent++;
        else if (in->components[i] < 0 || in->components[i] > 6)
            return -UK_DV_ERANGE;
        else comp_any++;
        if (!in->lens_spec_num[i] && !in->lens_spec_den[i])
            spec_absent++;
        else if (!in->lens_spec_num[i] || !in->lens_spec_den[i])
            return -UK_DV_EINVAL;
        else spec_any++;
    }
    if (comp_any && comp_absent) return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) for (j = i + 1; j < 4; j++)
        if (in->components[i] > 0 &&
            in->components[i] == in->components[j])
            return -UK_DV_EINVAL; /* 非零分量重复 */
    if (spec_any && spec_absent) return -UK_DV_EINVAL;
    if (spec_any &&
        ((uint64_t)in->lens_spec_num[0] * in->lens_spec_den[1] >
         (uint64_t)in->lens_spec_num[1] * in->lens_spec_den[0] ||
         (uint64_t)in->lens_spec_num[2] * in->lens_spec_den[3] >
         (uint64_t)in->lens_spec_num[3] * in->lens_spec_den[2]))
        return -UK_DV_ERANGE; /* 最短>最长 */
    if (!(in->color_space == -1 || in->color_space == 1 ||
          in->color_space == 65535) ||
        !(in->file_source == -1 || in->file_source == 3) ||
        !(in->scene_type == -1 || in->scene_type == 1))
        return -UK_DV_ERANGE;
    if (!uk_dv_exif_ext_str_ok(in->device_setting) ||
        !uk_dv_exif_ext_str_ok(in->camera_owner) ||
        !uk_dv_exif_ext_str_ok(in->body_serial) ||
        !uk_dv_exif_ext_str_ok(in->lens_make) ||
        !uk_dv_exif_ext_str_ok(in->lens_model) ||
        !uk_dv_exif_ext_str_ok(in->lens_serial))
        return -UK_DV_EINVAL;
    if (in->image_unique_id[0]) {
        for (i = 0; i < 32; i++) {
            char c = in->image_unique_id[i];
            if (!((c >= '0' && c <= '9') ||
                  (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F')))
                return -UK_DV_EINVAL;
        }
        if (in->image_unique_id[32]) return -UK_DV_EINVAL;
    }
    any = in->exif_version[0] || comp_any ||
          in->flashpix_version[0] || in->color_space >= 0 ||
          in->file_source >= 0 || in->scene_type >= 0 ||
          in->device_setting[0] || in->image_unique_id[0] ||
          in->camera_owner[0] || in->body_serial[0] ||
          spec_any || in->lens_make[0] || in->lens_model[0] ||
          in->lens_serial[0];
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext5_set = 1;
    memcpy(d->camera_exif_version, in->exif_version, 8);
    for (i = 0; i < 4; i++) {
        d->camera_exif_components[i] = in->components[i];
        d->camera_exif_lens_spec_num[i] = in->lens_spec_num[i];
        d->camera_exif_lens_spec_den[i] = in->lens_spec_den[i];
    }
    memcpy(d->camera_exif_flashpix_version,
           in->flashpix_version, 8);
    d->camera_exif_color_space = in->color_space;
    d->camera_exif_file_source = in->file_source;
    d->camera_exif_scene_type = in->scene_type;
    memcpy(d->camera_exif_device_setting, in->device_setting, 32);
    memcpy(d->camera_exif_image_unique_id,
           in->image_unique_id, 40);
    memcpy(d->camera_exif_camera_owner, in->camera_owner, 32);
    memcpy(d->camera_exif_body_serial, in->body_serial, 32);
    memcpy(d->camera_exif_lens_make, in->lens_make, 32);
    memcpy(d->camera_exif_lens_model, in->lens_model, 32);
    memcpy(d->camera_exif_lens_serial, in->lens_serial, 32);
    d->camera_exif_ext5_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext5(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext5 *out) {
    int open, i;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    for (i = 0; i < 4; i++) out->components[i] = -1;
    out->color_space = -1; out->file_source = -1;
    out->scene_type = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext5_set) return 0;
    out->set = 1;
    memcpy(out->exif_version, d->camera_exif_version, 8);
    for (i = 0; i < 4; i++) {
        out->components[i] = d->camera_exif_components[i];
        out->lens_spec_num[i] = d->camera_exif_lens_spec_num[i];
        out->lens_spec_den[i] = d->camera_exif_lens_spec_den[i];
    }
    memcpy(out->flashpix_version,
           d->camera_exif_flashpix_version, 8);
    out->color_space = d->camera_exif_color_space;
    out->file_source = d->camera_exif_file_source;
    out->scene_type = d->camera_exif_scene_type;
    memcpy(out->device_setting, d->camera_exif_device_setting, 32);
    memcpy(out->image_unique_id,
           d->camera_exif_image_unique_id, 40);
    memcpy(out->camera_owner, d->camera_exif_camera_owner, 32);
    memcpy(out->body_serial, d->camera_exif_body_serial, 32);
    memcpy(out->lens_make, d->camera_exif_lens_make, 32);
    memcpy(out->lens_model, d->camera_exif_lens_model, 32);
    memcpy(out->lens_serial, d->camera_exif_lens_serial, 32);
    out->exif_frames = d->camera_exif_ext5_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext5(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext5_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase11: SensitivityType 类型->在场位 (SOS/REI/ISO) */
static const int uk_dv_sens_mask[8] = {0, 1, 2, 4, 3, 5, 6, 7};
int uk_dv_camera_set_exif_ext6(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext6 *in) {
    int e, any, i, mask;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->sensitivity_type < -1 || in->sensitivity_type > 7 ||
        in->composite_image < -1 || in->composite_image > 3 ||
        !(in->focal_plane_resolution_unit == -1 ||
          (in->focal_plane_resolution_unit >= 2 &&
           in->focal_plane_resolution_unit <= 5)))
        return -UK_DV_ERANGE;
    mask = (in->standard_output_sensitivity ? 1 : 0) |
           (in->recommended_exposure_index ? 2 : 0) |
           (in->iso_speed ? 4 : 0);
    if (in->sensitivity_type >= 0 &&
        mask != uk_dv_sens_mask[in->sensitivity_type])
        return -UK_DV_EINVAL; /* 类型与在场面不一致 */
    if (!!in->iso_speed_latitude_yyy !=
        !!in->iso_speed_latitude_zzz)
        return -UK_DV_EINVAL; /* YYY/ZZZ 须成对 */
    if (in->iso_speed_latitude_yyy && !in->iso_speed)
        return -UK_DV_EINVAL; /* 纬度须有 ISOSpeed */
    if (!in->subject_distance_den && in->subject_distance_num)
        return -UK_DV_EINVAL;
    if (in->subject_area_count &&
        (in->subject_area_count < 2 ||
         in->subject_area_count > 4))
        return -UK_DV_ERANGE;
    for (i = 0; i < 4; i++) {
        if (in->subject_area[i] > 65535u) return -UK_DV_ERANGE;
        if (i >= (int)in->subject_area_count &&
            in->subject_area[i])
            return -UK_DV_EINVAL; /* 未用槽须 0 */
    }
    if (in->subject_area_count == 3 && !in->subject_area[2])
        return -UK_DV_EINVAL; /* 直径须正 */
    if (in->subject_area_count == 4 &&
        (!in->subject_area[2] || !in->subject_area[3]))
        return -UK_DV_EINVAL; /* 宽高须正 */
    if (!!in->flash_energy_num != !!in->flash_energy_den)
        return -UK_DV_EINVAL; /* FlashEnergy 同零/同正 */
    if (!!in->focal_plane_x_num != !!in->focal_plane_x_den ||
        !!in->focal_plane_y_num != !!in->focal_plane_y_den)
        return -UK_DV_EINVAL; /* 焦平面有理数半形 */
    if (!!in->focal_plane_x_den != !!in->focal_plane_y_den)
        return -UK_DV_EINVAL; /* X/Y 须成对 */
    if (!!in->focal_plane_x_den !=
        (in->focal_plane_resolution_unit >= 0))
        return -UK_DV_EINVAL; /* 焦平面与单位须同在场 */
    any = in->sensitivity_type >= 0 || mask ||
          in->iso_speed_latitude_yyy ||
          in->subject_distance_den || in->subject_area_count ||
          in->flash_energy_den || in->focal_plane_x_den ||
          in->composite_image >= 0;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext6_set = 1;
    d->camera_exif_sensitivity_type = in->sensitivity_type;
    d->camera_exif_std_output_sens =
        in->standard_output_sensitivity;
    d->camera_exif_recommended_ei =
        in->recommended_exposure_index;
    d->camera_exif_iso_speed = in->iso_speed;
    d->camera_exif_iso_lat_yyy = in->iso_speed_latitude_yyy;
    d->camera_exif_iso_lat_zzz = in->iso_speed_latitude_zzz;
    d->camera_exif_subject_dist_num = in->subject_distance_num;
    d->camera_exif_subject_dist_den = in->subject_distance_den;
    d->camera_exif_subject_area_count = in->subject_area_count;
    for (i = 0; i < 4; i++)
        d->camera_exif_subject_area[i] = in->subject_area[i];
    d->camera_exif_flash_energy_num = in->flash_energy_num;
    d->camera_exif_flash_energy_den = in->flash_energy_den;
    d->camera_exif_focal_plane_x_num = in->focal_plane_x_num;
    d->camera_exif_focal_plane_x_den = in->focal_plane_x_den;
    d->camera_exif_focal_plane_y_num = in->focal_plane_y_num;
    d->camera_exif_focal_plane_y_den = in->focal_plane_y_den;
    d->camera_exif_focal_plane_unit =
        in->focal_plane_resolution_unit;
    d->camera_exif_composite_image = in->composite_image;
    d->camera_exif_ext6_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext6(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext6 *out) {
    int open, i;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->sensitivity_type = -1;
    out->focal_plane_resolution_unit = -1;
    out->composite_image = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext6_set) return 0;
    out->set = 1;
    out->sensitivity_type = d->camera_exif_sensitivity_type;
    out->standard_output_sensitivity =
        d->camera_exif_std_output_sens;
    out->recommended_exposure_index =
        d->camera_exif_recommended_ei;
    out->iso_speed = d->camera_exif_iso_speed;
    out->iso_speed_latitude_yyy = d->camera_exif_iso_lat_yyy;
    out->iso_speed_latitude_zzz = d->camera_exif_iso_lat_zzz;
    out->subject_distance_num = d->camera_exif_subject_dist_num;
    out->subject_distance_den = d->camera_exif_subject_dist_den;
    out->subject_area_count = d->camera_exif_subject_area_count;
    for (i = 0; i < 4; i++)
        out->subject_area[i] = d->camera_exif_subject_area[i];
    out->flash_energy_num = d->camera_exif_flash_energy_num;
    out->flash_energy_den = d->camera_exif_flash_energy_den;
    out->focal_plane_x_num = d->camera_exif_focal_plane_x_num;
    out->focal_plane_x_den = d->camera_exif_focal_plane_x_den;
    out->focal_plane_y_num = d->camera_exif_focal_plane_y_num;
    out->focal_plane_y_den = d->camera_exif_focal_plane_y_den;
    out->focal_plane_resolution_unit =
        d->camera_exif_focal_plane_unit;
    out->composite_image = d->camera_exif_composite_image;
    out->exif_frames = d->camera_exif_ext6_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext6(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext6_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase12: OffsetTime 形校验 (同 phase7 口径) */
static int uk_dv_exif_offset_ok(const char *s) {
    int hh, mi, i;
    if (!s[0]) return 0;
    for (i = 0; i < 8 && s[i]; i++) ;
    if (i != 6 || (s[0] != '+' && s[0] != '-') || s[3] != ':' ||
        s[1] < '0' || s[1] > '9' || s[2] < '0' || s[2] > '9' ||
        s[4] < '0' || s[4] > '9' || s[5] < '0' || s[5] > '9')
        return -UK_DV_EINVAL;
    hh = (s[1] - '0') * 10 + s[2] - '0';
    mi = (s[4] - '0') * 10 + s[5] - '0';
    if (hh > 14 || mi > 59 || (hh == 14 && mi))
        return -UK_DV_ERANGE;
    return 0;
}
/* DEVICE-HAL phase12: SubSec 秒小数位校验 (空=缺席, 1..9 位数字) */
static int uk_dv_exif_subsec_ok(const char *s) {
    int i;
    if (!s[0]) return 0;
    for (i = 0; i < 16 && s[i]; i++) ;
    if (i == 16) return -UK_DV_EINVAL; /* 未终止不读越界 */
    if (i > 9) return -UK_DV_ERANGE;
    for (i = 0; s[i]; i++)
        if (s[i] < '0' || s[i] > '9') return -UK_DV_EINVAL;
    return 0;
}
int uk_dv_camera_set_exif_ext7(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext7 *in) {
    int e, any, r, i;
    const int32_t *nums[5], *dens[5];
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    r = uk_dv_exif_dt_ok(in->datetime_digitized, 20, 1);
    if (r) return r;
    r = uk_dv_exif_offset_ok(in->offset_time_digitized);
    if (r) return r;
    r = uk_dv_exif_subsec_ok(in->subsec_time);
    if (r) return r;
    r = uk_dv_exif_subsec_ok(in->subsec_time_original);
    if (r) return r;
    r = uk_dv_exif_subsec_ok(in->subsec_time_digitized);
    if (r) return r;
    nums[0] = &in->shutter_speed_num; dens[0] = &in->shutter_speed_den;
    nums[1] = &in->aperture_num; dens[1] = &in->aperture_den;
    nums[2] = &in->brightness_num; dens[2] = &in->brightness_den;
    nums[3] = &in->exposure_bias_num; dens[3] = &in->exposure_bias_den;
    nums[4] = &in->max_aperture_num; dens[4] = &in->max_aperture_den;
    for (i = 0; i < 5; i++) {
        if (*dens[i] < 0) return -UK_DV_EINVAL; /* 分母须正 */
        if (!*dens[i] && *nums[i]) return -UK_DV_EINVAL;
    }
    if ((in->aperture_den && in->aperture_num < 0) ||
        (in->max_aperture_den && in->max_aperture_num < 0))
        return -UK_DV_EINVAL; /* APEX 光圈值非负 */
    any = in->datetime_digitized[0] ||
          in->offset_time_digitized[0] || in->subsec_time[0] ||
          in->subsec_time_original[0] ||
          in->subsec_time_digitized[0] || in->shutter_speed_den ||
          in->aperture_den || in->brightness_den ||
          in->exposure_bias_den || in->max_aperture_den;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext7_set = 1;
    memcpy(d->camera_exif_dt_digitized, in->datetime_digitized, 20);
    memcpy(d->camera_exif_offset_digitized,
           in->offset_time_digitized, 8);
    memcpy(d->camera_exif_subsec, in->subsec_time, 16);
    memcpy(d->camera_exif_subsec_original,
           in->subsec_time_original, 16);
    memcpy(d->camera_exif_subsec_digitized,
           in->subsec_time_digitized, 16);
    d->camera_exif_shutter_num = in->shutter_speed_num;
    d->camera_exif_shutter_den = in->shutter_speed_den;
    d->camera_exif_aperture_num = in->aperture_num;
    d->camera_exif_aperture_den = in->aperture_den;
    d->camera_exif_brightness_num = in->brightness_num;
    d->camera_exif_brightness_den = in->brightness_den;
    d->camera_exif_bias_num = in->exposure_bias_num;
    d->camera_exif_bias_den = in->exposure_bias_den;
    d->camera_exif_max_aperture_num = in->max_aperture_num;
    d->camera_exif_max_aperture_den = in->max_aperture_den;
    d->camera_exif_ext7_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext7(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext7 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext7_set) return 0;
    out->set = 1;
    memcpy(out->datetime_digitized, d->camera_exif_dt_digitized, 20);
    memcpy(out->offset_time_digitized,
           d->camera_exif_offset_digitized, 8);
    memcpy(out->subsec_time, d->camera_exif_subsec, 16);
    memcpy(out->subsec_time_original,
           d->camera_exif_subsec_original, 16);
    memcpy(out->subsec_time_digitized,
           d->camera_exif_subsec_digitized, 16);
    out->shutter_speed_num = d->camera_exif_shutter_num;
    out->shutter_speed_den = d->camera_exif_shutter_den;
    out->aperture_num = d->camera_exif_aperture_num;
    out->aperture_den = d->camera_exif_aperture_den;
    out->brightness_num = d->camera_exif_brightness_num;
    out->brightness_den = d->camera_exif_brightness_den;
    out->exposure_bias_num = d->camera_exif_bias_num;
    out->exposure_bias_den = d->camera_exif_bias_den;
    out->max_aperture_num = d->camera_exif_max_aperture_num;
    out->max_aperture_den = d->camera_exif_max_aperture_den;
    out->exif_frames = d->camera_exif_ext7_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext7(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext7_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase13: RelatedSoundFile 8.3 文件名校验 */
static int uk_dv_exif_related_ok(const char *s) {
    int i, dot = -1;
    if (!s[0]) return 0;
    for (i = 0; i < 16 && s[i]; i++)
        if (s[i] == '.') { if (dot >= 0) return -UK_DV_EINVAL; dot = i; }
    if (i == 16 || dot < 1 || dot > 8 || i - dot != 4)
        return -UK_DV_EINVAL;
    for (i = 0; s[i]; i++) {
        char ch = s[i];
        if (i == dot) continue;
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9')) continue;
        if (i < dot && (ch == '_' || ch == '-')) continue;
        return -UK_DV_EINVAL;
    }
    return 0;
}
int uk_dv_camera_set_exif_ext8(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext8 *in) {
    int e, any, r;
    uint32_t i;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    r = uk_dv_exif_offset_ok(in->offset_time);
    if (r) return r;
    if (in->maker_note_len > 64) return -UK_DV_ERANGE;
    for (i = in->maker_note_len; i < 64; i++)
        if (in->maker_note[i]) return -UK_DV_EINVAL; /* len 后须零 */
    for (i = 0; i < 64; i++) {
        if (!in->user_comment[i]) break;
        if (in->user_comment[i] < 0x20 ||
            in->user_comment[i] > 0x7E)
            return -UK_DV_EINVAL;
    }
    if (i == 64) return -UK_DV_EINVAL; /* 未终止不读越界 */
    r = uk_dv_exif_related_ok(in->related_sound_file);
    if (r) return r;
    if (in->source_image_number[0] > 65535u ||
        in->source_image_number[1] > 65535u)
        return -UK_DV_ERANGE;
    if ((in->source_image_number[0] == 0) !=
        (in->source_image_number[1] == 0) ||
        in->source_image_number[0] > in->source_image_number[1])
        return -UK_DV_EINVAL; /* 须 1<=m<=n 或同零缺席 */
    if ((in->gamma_num == 0) != (in->gamma_den == 0))
        return -UK_DV_EINVAL; /* Gamma 同零/同正 */
    any = in->offset_time[0] || in->maker_note_len ||
          in->user_comment[0] || in->related_sound_file[0] ||
          in->source_image_number[1] || in->gamma_den;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext8_set = 1;
    memcpy(d->camera_exif_offset_time, in->offset_time, 8);
    memcpy(d->camera_exif_maker_note, in->maker_note, 64);
    d->camera_exif_maker_note_len = in->maker_note_len;
    memcpy(d->camera_exif_user_comment, in->user_comment, 64);
    memcpy(d->camera_exif_related_sound,
           in->related_sound_file, 16);
    d->camera_exif_source_image_number[0] =
        in->source_image_number[0];
    d->camera_exif_source_image_number[1] =
        in->source_image_number[1];
    d->camera_exif_gamma_num = in->gamma_num;
    d->camera_exif_gamma_den = in->gamma_den;
    d->camera_exif_ext8_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext8(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext8 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext8_set) return 0;
    out->set = 1;
    memcpy(out->offset_time, d->camera_exif_offset_time, 8);
    memcpy(out->maker_note, d->camera_exif_maker_note, 64);
    out->maker_note_len = d->camera_exif_maker_note_len;
    memcpy(out->user_comment, d->camera_exif_user_comment, 64);
    memcpy(out->related_sound_file, d->camera_exif_related_sound, 16);
    out->source_image_number[0] =
        d->camera_exif_source_image_number[0];
    out->source_image_number[1] =
        d->camera_exif_source_image_number[1];
    out->gamma_num = d->camera_exif_gamma_num;
    out->gamma_den = d->camera_exif_gamma_den;
    out->exif_frames = d->camera_exif_ext8_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext8(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext8_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase14: 有理数组校验 (全零=缺席; positive 时 num
 * 须正, 否则 num 可零; den 恒须正) 返回 1 在场/0 缺席/负 errno */
static int uk_dv_exif_rats_ok(const uint32_t *num,
                              const uint32_t *den, int count,
                              int positive) {
    int i, any = 0;
    for (i = 0; i < count; i++)
        if (num[i] || den[i]) any = 1;
    if (!any) return 0;
    for (i = 0; i < count; i++)
        if (!den[i] || (positive && !num[i]))
            return -UK_DV_EINVAL;
    return 1;
}
/* DEVICE-HAL phase14: 可打印 ASCII 串校验 (空串=缺席) */
static int uk_dv_exif_printable_ok(const char *s, int cap) {
    int i;
    for (i = 0; i < cap; i++) {
        if (!s[i]) return 0;
        if (s[i] < 0x20 || s[i] > 0x7E) return -UK_DV_EINVAL;
    }
    return -UK_DV_EINVAL; /* 未终止不读越界 */
}
int uk_dv_camera_set_exif_ext9(uk_dv *d, uint32_t cam_id,
                               const uk_dv_camera_exif_ext9 *in) {
    int e, any, wp, pc, cf, rb, i;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->x_resolution_num == 0) != (in->x_resolution_den == 0) ||
        (in->y_resolution_num == 0) != (in->y_resolution_den == 0))
        return -UK_DV_EINVAL; /* 分辨率同零/同正 */
    if (in->resolution_unit != 0 && in->resolution_unit != 2 &&
        in->resolution_unit != 3)
        return -UK_DV_EINVAL; /* EXIF 单位只 2 英寸/3 厘米 */
    if (uk_dv_exif_printable_ok(in->artist, 32) < 0)
        return -UK_DV_EINVAL;
    if (uk_dv_exif_printable_ok(in->copyright, 64) < 0)
        return -UK_DV_EINVAL;
    wp = uk_dv_exif_rats_ok(in->white_point_num,
                            in->white_point_den, 2, 1);
    pc = uk_dv_exif_rats_ok(in->primary_chromaticities_num,
                            in->primary_chromaticities_den, 6, 1);
    cf = uk_dv_exif_rats_ok(in->ycbcr_coefficients_num,
                            in->ycbcr_coefficients_den, 3, 1);
    rb = uk_dv_exif_rats_ok(in->reference_black_white_num,
                            in->reference_black_white_den, 6, 0);
    if (wp < 0 || pc < 0 || cf < 0 || rb < 0) return -UK_DV_EINVAL;
    if (in->ycbcr_positioning != 0 && in->ycbcr_positioning != 1 &&
        in->ycbcr_positioning != 2)
        return -UK_DV_EINVAL; /* 1 居中/2 同位 */
    any = in->x_resolution_den || in->y_resolution_den ||
          in->resolution_unit || in->artist[0] || wp || pc || cf ||
          in->ycbcr_positioning || rb || in->copyright[0];
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext9_set = 1;
    d->camera_exif_xres_num = in->x_resolution_num;
    d->camera_exif_xres_den = in->x_resolution_den;
    d->camera_exif_yres_num = in->y_resolution_num;
    d->camera_exif_yres_den = in->y_resolution_den;
    d->camera_exif_resolution_unit = in->resolution_unit;
    memcpy(d->camera_exif_artist, in->artist, 32);
    for (i = 0; i < 2; i++) {
        d->camera_exif_white_point_num[i] = in->white_point_num[i];
        d->camera_exif_white_point_den[i] = in->white_point_den[i];
    }
    for (i = 0; i < 6; i++) {
        d->camera_exif_chromaticities_num[i] =
            in->primary_chromaticities_num[i];
        d->camera_exif_chromaticities_den[i] =
            in->primary_chromaticities_den[i];
        d->camera_exif_ref_bw_num[i] =
            in->reference_black_white_num[i];
        d->camera_exif_ref_bw_den[i] =
            in->reference_black_white_den[i];
    }
    for (i = 0; i < 3; i++) {
        d->camera_exif_ycbcr_coeff_num[i] =
            in->ycbcr_coefficients_num[i];
        d->camera_exif_ycbcr_coeff_den[i] =
            in->ycbcr_coefficients_den[i];
    }
    d->camera_exif_ycbcr_positioning = in->ycbcr_positioning;
    memcpy(d->camera_exif_copyright, in->copyright, 64);
    d->camera_exif_ext9_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext9(uk_dv *d, uint32_t cam_id,
                               uk_dv_camera_exif_ext9 *out) {
    int open, i;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext9_set) return 0;
    out->set = 1;
    out->x_resolution_num = d->camera_exif_xres_num;
    out->x_resolution_den = d->camera_exif_xres_den;
    out->y_resolution_num = d->camera_exif_yres_num;
    out->y_resolution_den = d->camera_exif_yres_den;
    out->resolution_unit = d->camera_exif_resolution_unit;
    memcpy(out->artist, d->camera_exif_artist, 32);
    for (i = 0; i < 2; i++) {
        out->white_point_num[i] = d->camera_exif_white_point_num[i];
        out->white_point_den[i] = d->camera_exif_white_point_den[i];
    }
    for (i = 0; i < 6; i++) {
        out->primary_chromaticities_num[i] =
            d->camera_exif_chromaticities_num[i];
        out->primary_chromaticities_den[i] =
            d->camera_exif_chromaticities_den[i];
        out->reference_black_white_num[i] = d->camera_exif_ref_bw_num[i];
        out->reference_black_white_den[i] = d->camera_exif_ref_bw_den[i];
    }
    for (i = 0; i < 3; i++) {
        out->ycbcr_coefficients_num[i] =
            d->camera_exif_ycbcr_coeff_num[i];
        out->ycbcr_coefficients_den[i] =
            d->camera_exif_ycbcr_coeff_den[i];
    }
    out->ycbcr_positioning = d->camera_exif_ycbcr_positioning;
    memcpy(out->copyright, d->camera_exif_copyright, 64);
    out->exif_frames = d->camera_exif_ext9_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext9(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext9_clear_state(d); /* 真删单源 */
    return 0;
}
int uk_dv_camera_set_exif_ext10(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext10 *in) {
    int e, any, i;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->bits_per_sample_count > 4) return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) {
        if (i < (int)in->bits_per_sample_count) {
            if (in->bits_per_sample[i] < 1 ||
                in->bits_per_sample[i] > 32)
                return -UK_DV_EINVAL; /* 每元 1..32 */
        } else if (in->bits_per_sample[i])
            return -UK_DV_EINVAL; /* 未用槽须零 */
    }
    if (in->compression != 0 && in->compression != 1 &&
        in->compression != 6)
        return -UK_DV_EINVAL; /* 1 未压缩/6 JPEG */
    if (in->photometric_interpretation != -1 &&
        in->photometric_interpretation != 0 &&
        in->photometric_interpretation != 1 &&
        in->photometric_interpretation != 2 &&
        in->photometric_interpretation != 3 &&
        in->photometric_interpretation != 4 &&
        in->photometric_interpretation != 5 &&
        in->photometric_interpretation != 6 &&
        in->photometric_interpretation != 8)
        return -UK_DV_EINVAL;
    if (in->samples_per_pixel < 0 || in->samples_per_pixel > 4)
        return -UK_DV_EINVAL;
    if (in->planar_configuration != 0 &&
        in->planar_configuration != 1 &&
        in->planar_configuration != 2)
        return -UK_DV_EINVAL; /* 1 chunky/2 planar */
    if ((in->ycbcr_subsampling[0] == 0) !=
        (in->ycbcr_subsampling[1] == 0))
        return -UK_DV_EINVAL; /* 两元同零/同在场 */
    if (in->ycbcr_subsampling[0] &&
        in->ycbcr_subsampling[0] != 1 &&
        in->ycbcr_subsampling[0] != 2 &&
        in->ycbcr_subsampling[0] != 4)
        return -UK_DV_EINVAL; /* 横 1/2/4 */
    if (in->ycbcr_subsampling[1] > 2)
        return -UK_DV_EINVAL; /* 纵 1/2 */
    if (in->source_exposure_times_len > 64)
        return -UK_DV_EINVAL;
    for (i = (int)in->source_exposure_times_len; i < 64; i++)
        if (in->source_exposure_times[i])
            return -UK_DV_EINVAL; /* len 后隐藏字节拒 */
    any = in->image_width || in->image_length ||
          in->bits_per_sample_count || in->compression ||
          in->photometric_interpretation >= 0 ||
          in->samples_per_pixel || in->planar_configuration ||
          in->ycbcr_subsampling[0] ||
          in->source_exposure_times_len;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext10_set = 1;
    d->camera_exif_image_width = in->image_width;
    d->camera_exif_image_length = in->image_length;
    d->camera_exif_bits_count = in->bits_per_sample_count;
    for (i = 0; i < 4; i++)
        d->camera_exif_bits_per_sample[i] = in->bits_per_sample[i];
    d->camera_exif_compression = in->compression;
    d->camera_exif_photometric = in->photometric_interpretation;
    d->camera_exif_samples_per_pixel = in->samples_per_pixel;
    d->camera_exif_planar_configuration = in->planar_configuration;
    d->camera_exif_ycbcr_subsampling[0] = in->ycbcr_subsampling[0];
    d->camera_exif_ycbcr_subsampling[1] = in->ycbcr_subsampling[1];
    memcpy(d->camera_exif_source_exp_times,
           in->source_exposure_times, 64);
    d->camera_exif_source_exp_times_len =
        in->source_exposure_times_len;
    d->camera_exif_ext10_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext10(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext10 *out) {
    int open, i;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->photometric_interpretation = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext10_set) return 0;
    out->set = 1;
    out->image_width = d->camera_exif_image_width;
    out->image_length = d->camera_exif_image_length;
    out->bits_per_sample_count = d->camera_exif_bits_count;
    for (i = 0; i < 4; i++)
        out->bits_per_sample[i] = d->camera_exif_bits_per_sample[i];
    out->compression = d->camera_exif_compression;
    out->photometric_interpretation = d->camera_exif_photometric;
    out->samples_per_pixel = d->camera_exif_samples_per_pixel;
    out->planar_configuration = d->camera_exif_planar_configuration;
    out->ycbcr_subsampling[0] = d->camera_exif_ycbcr_subsampling[0];
    out->ycbcr_subsampling[1] = d->camera_exif_ycbcr_subsampling[1];
    memcpy(out->source_exposure_times,
           d->camera_exif_source_exp_times, 64);
    out->source_exposure_times_len =
        d->camera_exif_source_exp_times_len;
    out->exif_frames = d->camera_exif_ext10_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext10(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext10_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase16: UNICODE 面 UTF-16BE 校验 (偶长、无 BOM/
 * NUL 单元/C0 控制 (tab 除外)/孤代理, 代理对须成对) */
static int uk_dv_exif_uc_unicode_ok(const uint8_t *b, uint32_t len) {
    uint32_t i;
    if (!len || (len & 1)) return -UK_DV_EINVAL;
    for (i = 0; i < len; i += 2) {
        uint32_t u = ((uint32_t)b[i] << 8) | b[i + 1];
        if (!u || u == 0xFEFF || u == 0xFFFE ||
            (u < 0x20 && u != 0x09) || u == 0x7F)
            return -UK_DV_EINVAL;
        if (u >= 0xD800 && u <= 0xDBFF) {
            uint32_t v;
            if (i + 4 > len) return -UK_DV_EINVAL;
            v = ((uint32_t)b[i + 2] << 8) | b[i + 3];
            if (v < 0xDC00 || v > 0xDFFF) return -UK_DV_EINVAL;
            i += 2;
        } else if (u >= 0xDC00 && u <= 0xDFFF)
            return -UK_DV_EINVAL; /* 孤低代理 */
    }
    return 0;
}
/* DEVICE-HAL phase16: JIS 面 ISO-2022-JP 校验 (ASCII 态可打印/
 * tab; ESC$B/ESC$@ 入汉字态双字节 0x21..0x7E 成对; ESC(B/J
 * 回 ASCII 态且须以 ASCII 态收尾; SO/SI 与 X 0212 不收) */
static int uk_dv_exif_uc_jis_ok(const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int kanji = 0;
    if (!len) return -UK_DV_EINVAL;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (i + 2 >= len) return -UK_DV_EINVAL;
            if (b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                kanji = 1; i += 3;
            } else if (b[i + 1] == '(' &&
                       (b[i + 2] == 'B' || b[i + 2] == 'J')) {
                kanji = 0; i += 3;
            } else return -UK_DV_EINVAL;
        } else if (kanji) {
            if (i + 1 >= len || b[i] < 0x21 || b[i] > 0x7E ||
                b[i + 1] < 0x21 || b[i + 1] > 0x7E)
                return -UK_DV_EINVAL;
            i += 2;
        } else {
            if (b[i] != 0x09 && (b[i] < 0x20 || b[i] > 0x7E))
                return -UK_DV_EINVAL;
            i++;
        }
    }
    return kanji ? -UK_DV_EINVAL : 0;
}
int uk_dv_camera_set_exif_ext11(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext11 *in) {
    int e, any, i;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (uk_dv_exif_printable_ok(in->copyright_photographer, 64) < 0 ||
        uk_dv_exif_printable_ok(in->copyright_editor, 64) < 0)
        return -UK_DV_EINVAL;
    if (in->user_comment_charset != 0 &&
        in->user_comment_charset != UK_DV_EXIF_UC_UNICODE &&
        in->user_comment_charset != UK_DV_EXIF_UC_JIS)
        return -UK_DV_EINVAL;
    if (in->user_comment_len > 64) return -UK_DV_EINVAL;
    if ((in->user_comment_charset == 0) !=
        (in->user_comment_len == 0))
        return -UK_DV_EINVAL; /* 字符集与字节同在场/同缺席 */
    for (i = (int)in->user_comment_len; i < 64; i++)
        if (in->user_comment_bytes[i])
            return -UK_DV_EINVAL; /* len 后隐藏字节拒 */
    if (in->user_comment_charset == UK_DV_EXIF_UC_UNICODE &&
        uk_dv_exif_uc_unicode_ok(in->user_comment_bytes,
                                 in->user_comment_len) < 0)
        return -UK_DV_EINVAL;
    if (in->user_comment_charset == UK_DV_EXIF_UC_JIS &&
        uk_dv_exif_uc_jis_ok(in->user_comment_bytes,
                             in->user_comment_len) < 0)
        return -UK_DV_EINVAL;
    any = in->copyright_photographer[0] || in->copyright_editor[0] ||
          in->user_comment_charset;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext11_set = 1;
    memcpy(d->camera_exif_copyright_photographer,
           in->copyright_photographer, 64);
    memcpy(d->camera_exif_copyright_editor,
           in->copyright_editor, 64);
    d->camera_exif_user_comment_charset = in->user_comment_charset;
    memcpy(d->camera_exif_user_comment_bytes,
           in->user_comment_bytes, 64);
    d->camera_exif_user_comment_len = in->user_comment_len;
    d->camera_exif_ext11_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext11(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext11 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext11_set) return 0;
    out->set = 1;
    memcpy(out->copyright_photographer,
           d->camera_exif_copyright_photographer, 64);
    memcpy(out->copyright_editor, d->camera_exif_copyright_editor, 64);
    out->user_comment_charset = d->camera_exif_user_comment_charset;
    memcpy(out->user_comment_bytes,
           d->camera_exif_user_comment_bytes, 64);
    out->user_comment_len = d->camera_exif_user_comment_len;
    out->exif_frames = d->camera_exif_ext11_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext11(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext11_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase17: ext12 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext12(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext12 *in) {
    int e, any, i; uint32_t cells;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (uk_dv_exif_printable_ok(in->document_name, 64) < 0 ||
        uk_dv_exif_printable_ok(in->image_description, 64) < 0 ||
        uk_dv_exif_printable_ok(in->host_computer, 32) < 0 ||
        uk_dv_exif_printable_ok(in->spectral_sensitivity, 32) < 0)
        return -UK_DV_EINVAL;
    if ((in->compressed_bits_num == 0) !=
        (in->compressed_bits_den == 0) ||
        (in->exposure_index_num == 0) !=
        (in->exposure_index_den == 0))
        return -UK_DV_EINVAL; /* 有理数同零/同正 */
    if ((in->subject_location[0] == 0) !=
        (in->subject_location[1] == 0) ||
        in->subject_location[0] > 65535u ||
        in->subject_location[1] > 65535u)
        return -UK_DV_EINVAL; /* SHORT[2] 同零/同在场 */
    if ((in->cfa_repeat_x == 0) != (in->cfa_repeat_y == 0) ||
        in->cfa_repeat_x > 16 || in->cfa_repeat_y > 16)
        return -UK_DV_EINVAL;
    cells = in->cfa_repeat_x * in->cfa_repeat_y;
    if (cells > 64) return -UK_DV_EINVAL;
    for (i = 0; i < 64; i++) {
        if (i < (int)cells) {
            if (in->cfa_pattern[i] > 6) return -UK_DV_EINVAL;
        } else if (in->cfa_pattern[i])
            return -UK_DV_EINVAL; /* 乘积后隐藏字节拒 */
    }
    any = in->document_name[0] || in->image_description[0] ||
          in->host_computer[0] || in->spectral_sensitivity[0] ||
          in->compressed_bits_den || in->subject_location[0] ||
          in->exposure_index_den || in->cfa_repeat_x;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext12_set = 1;
    memcpy(d->camera_exif_document_name, in->document_name, 64);
    memcpy(d->camera_exif_image_description,
           in->image_description, 64);
    memcpy(d->camera_exif_host_computer, in->host_computer, 32);
    memcpy(d->camera_exif_spectral_sensitivity,
           in->spectral_sensitivity, 32);
    d->camera_exif_compressed_bits_num = in->compressed_bits_num;
    d->camera_exif_compressed_bits_den = in->compressed_bits_den;
    d->camera_exif_subject_location[0] = in->subject_location[0];
    d->camera_exif_subject_location[1] = in->subject_location[1];
    d->camera_exif_exposure_index_num = in->exposure_index_num;
    d->camera_exif_exposure_index_den = in->exposure_index_den;
    d->camera_exif_cfa_repeat_x = in->cfa_repeat_x;
    d->camera_exif_cfa_repeat_y = in->cfa_repeat_y;
    memcpy(d->camera_exif_cfa_pattern, in->cfa_pattern, 64);
    d->camera_exif_ext12_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext12(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext12 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext12_set) return 0;
    out->set = 1;
    memcpy(out->document_name, d->camera_exif_document_name, 64);
    memcpy(out->image_description,
           d->camera_exif_image_description, 64);
    memcpy(out->host_computer, d->camera_exif_host_computer, 32);
    memcpy(out->spectral_sensitivity,
           d->camera_exif_spectral_sensitivity, 32);
    out->compressed_bits_num = d->camera_exif_compressed_bits_num;
    out->compressed_bits_den = d->camera_exif_compressed_bits_den;
    out->subject_location[0] = d->camera_exif_subject_location[0];
    out->subject_location[1] = d->camera_exif_subject_location[1];
    out->exposure_index_num = d->camera_exif_exposure_index_num;
    out->exposure_index_den = d->camera_exif_exposure_index_den;
    out->cfa_repeat_x = d->camera_exif_cfa_repeat_x;
    out->cfa_repeat_y = d->camera_exif_cfa_repeat_y;
    memcpy(out->cfa_pattern, d->camera_exif_cfa_pattern, 64);
    out->exif_frames = d->camera_exif_ext12_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext12(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext12_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase18: ext13 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext13(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext13 *in) {
    static const char *icc_classes[] = {
        "mntr", "scnr", "prtr", "link", "spac", "abst", "nmcl" };
    int e, any, i, icc_class_ok = 0; uint32_t cells, icc_size;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->new_subfile_type < -1 || in->new_subfile_type > 7 ||
        in->thresholding < 0 || in->thresholding > 3 ||
        (in->fill_order != 0 && in->fill_order != 1 &&
         in->fill_order != 2))
        return -UK_DV_EINVAL;
    if (uk_dv_exif_printable_ok(in->page_name, 64) < 0)
        return -UK_DV_EINVAL;
    if ((in->page_number[0] == 0 && in->page_number[1] == 0) == 0 &&
        (in->page_number[1] == 0 ||
         in->page_number[0] >= in->page_number[1] ||
         in->page_number[1] > 65535u))
        return -UK_DV_EINVAL; /* page<total, SHORT[2] */
    if (in->halftone_hints[0] > 255u ||
        in->halftone_hints[1] > 255u ||
        in->halftone_hints[0] > in->halftone_hints[1])
        return -UK_DV_EINVAL;
    if ((in->cfa_repeat_dim[0] == 0) !=
        (in->cfa_repeat_dim[1] == 0) ||
        in->cfa_repeat_dim[0] > 16 || in->cfa_repeat_dim[1] > 16 ||
        in->cfa_repeat_dim[0] * in->cfa_repeat_dim[1] > 64)
        return -UK_DV_EINVAL;
    if ((in->battery_num == 0) != (in->battery_den == 0))
        return -UK_DV_EINVAL; /* 有理数同零/同正 */
    if (in->intercolor_profile_len != 0 &&
        (in->intercolor_profile_len < 16 ||
         in->intercolor_profile_len > 64))
        return -UK_DV_EINVAL;
    for (i = (int)in->intercolor_profile_len; i < 64; i++)
        if (in->intercolor_profile[i])
            return -UK_DV_EINVAL; /* len 后隐藏字节拒 */
    if (in->intercolor_profile_len) {
        icc_size = ((uint32_t)in->intercolor_profile[0] << 24) |
                   ((uint32_t)in->intercolor_profile[1] << 16) |
                   ((uint32_t)in->intercolor_profile[2] << 8) |
                   (uint32_t)in->intercolor_profile[3];
        if (icc_size != in->intercolor_profile_len)
            return -UK_DV_EINVAL; /* ICC 头 size 须等于 len */
        for (i = 0; i < 7; i++)
            if (!memcmp(in->intercolor_profile + 12,
                        icc_classes[i], 4))
                icc_class_ok = 1;
        if (!icc_class_ok) return -UK_DV_EINVAL;
    }
    if ((in->oecf_columns == 0) != (in->oecf_rows == 0) ||
        in->oecf_columns > 4 || in->oecf_rows > 4)
        return -UK_DV_EINVAL;
    cells = in->oecf_columns * in->oecf_rows;
    for (i = 0; i < 16; i++) {
        if (i < (int)cells) {
            if (in->oecf_num[i] < 0 || in->oecf_den[i] <= 0)
                return -UK_DV_EINVAL;
        } else if (in->oecf_num[i] || in->oecf_den[i])
            return -UK_DV_EINVAL; /* 乘积后隐藏项拒 */
    }
    any = in->new_subfile_type >= 0 || in->thresholding ||
          in->fill_order || in->page_name[0] ||
          in->page_number[1] || in->halftone_hints[0] ||
          in->halftone_hints[1] || in->cfa_repeat_dim[0] ||
          in->battery_den || in->intercolor_profile_len ||
          in->oecf_columns;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext13_set = 1;
    d->camera_exif_new_subfile_type = in->new_subfile_type;
    d->camera_exif_thresholding = in->thresholding;
    d->camera_exif_fill_order = in->fill_order;
    memcpy(d->camera_exif_page_name, in->page_name, 64);
    d->camera_exif_page_number[0] = in->page_number[0];
    d->camera_exif_page_number[1] = in->page_number[1];
    d->camera_exif_halftone_hints[0] = in->halftone_hints[0];
    d->camera_exif_halftone_hints[1] = in->halftone_hints[1];
    d->camera_exif_cfa_repeat_dim[0] = in->cfa_repeat_dim[0];
    d->camera_exif_cfa_repeat_dim[1] = in->cfa_repeat_dim[1];
    d->camera_exif_battery_num = in->battery_num;
    d->camera_exif_battery_den = in->battery_den;
    memcpy(d->camera_exif_intercolor_profile,
           in->intercolor_profile, 64);
    d->camera_exif_intercolor_profile_len =
        in->intercolor_profile_len;
    d->camera_exif_oecf_columns = in->oecf_columns;
    d->camera_exif_oecf_rows = in->oecf_rows;
    memcpy(d->camera_exif_oecf_num, in->oecf_num,
           sizeof(d->camera_exif_oecf_num));
    memcpy(d->camera_exif_oecf_den, in->oecf_den,
           sizeof(d->camera_exif_oecf_den));
    d->camera_exif_ext13_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext13(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext13 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->new_subfile_type = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext13_set) return 0;
    out->set = 1;
    out->new_subfile_type = d->camera_exif_new_subfile_type;
    out->thresholding = d->camera_exif_thresholding;
    out->fill_order = d->camera_exif_fill_order;
    memcpy(out->page_name, d->camera_exif_page_name, 64);
    out->page_number[0] = d->camera_exif_page_number[0];
    out->page_number[1] = d->camera_exif_page_number[1];
    out->halftone_hints[0] = d->camera_exif_halftone_hints[0];
    out->halftone_hints[1] = d->camera_exif_halftone_hints[1];
    out->cfa_repeat_dim[0] = d->camera_exif_cfa_repeat_dim[0];
    out->cfa_repeat_dim[1] = d->camera_exif_cfa_repeat_dim[1];
    out->battery_num = d->camera_exif_battery_num;
    out->battery_den = d->camera_exif_battery_den;
    memcpy(out->intercolor_profile,
           d->camera_exif_intercolor_profile, 64);
    out->intercolor_profile_len =
        d->camera_exif_intercolor_profile_len;
    out->oecf_columns = d->camera_exif_oecf_columns;
    out->oecf_rows = d->camera_exif_oecf_rows;
    memcpy(out->oecf_num, d->camera_exif_oecf_num,
           sizeof(out->oecf_num));
    memcpy(out->oecf_den, d->camera_exif_oecf_den,
           sizeof(out->oecf_den));
    out->exif_frames = d->camera_exif_ext13_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext13(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext13_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase19: ext14 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext14(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext14 *in) {
    int e, any, i; uint32_t cells;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->subfile_type < 0 || in->subfile_type > 3 ||
        in->gray_response_unit < 0 || in->gray_response_unit > 5 ||
        in->predictor < 0 || in->predictor > 3 ||
        in->ink_set < 0 || in->ink_set > 2 ||
        in->number_of_inks < 0 || in->number_of_inks > 16)
        return -UK_DV_EINVAL;
    if ((in->cell_width == 0) != (in->cell_length == 0) ||
        in->cell_width > 65535u || in->cell_length > 65535u)
        return -UK_DV_EINVAL;
    if ((in->x_position_num == 0) != (in->x_position_den == 0) ||
        (in->y_position_num == 0) != (in->y_position_den == 0))
        return -UK_DV_EINVAL; /* 有理数同零/同正 */
    if (uk_dv_exif_printable_ok(in->target_printer, 32) < 0)
        return -UK_DV_EINVAL;
    if ((in->sfr_columns == 0) != (in->sfr_rows == 0) ||
        in->sfr_columns > 4 || in->sfr_rows > 4)
        return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) {
        if (uk_dv_exif_printable_ok(in->sfr_names[i], 16) < 0)
            return -UK_DV_EINVAL;
        if (i < (int)in->sfr_columns) {
            if (!in->sfr_names[i][0]) return -UK_DV_EINVAL;
        } else if (in->sfr_names[i][0])
            return -UK_DV_EINVAL; /* 列数后隐藏列名拒 */
    }
    cells = in->sfr_columns * in->sfr_rows;
    for (i = 0; i < 16; i++) {
        if (i < (int)cells) {
            if (in->sfr_num[i] < 0 || in->sfr_den[i] <= 0)
                return -UK_DV_EINVAL;
        } else if (in->sfr_num[i] || in->sfr_den[i])
            return -UK_DV_EINVAL; /* 乘积后隐藏项拒 */
    }
    any = in->subfile_type || in->cell_width ||
          in->x_position_den || in->y_position_den ||
          in->gray_response_unit || in->predictor || in->ink_set ||
          in->number_of_inks || in->target_printer[0] ||
          in->sfr_columns;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext14_set = 1;
    d->camera_exif_subfile_type = in->subfile_type;
    d->camera_exif_cell_width = in->cell_width;
    d->camera_exif_cell_length = in->cell_length;
    d->camera_exif_x_position_num = in->x_position_num;
    d->camera_exif_x_position_den = in->x_position_den;
    d->camera_exif_y_position_num = in->y_position_num;
    d->camera_exif_y_position_den = in->y_position_den;
    d->camera_exif_gray_response_unit = in->gray_response_unit;
    d->camera_exif_predictor = in->predictor;
    d->camera_exif_ink_set = in->ink_set;
    d->camera_exif_number_of_inks = in->number_of_inks;
    memcpy(d->camera_exif_target_printer, in->target_printer, 32);
    d->camera_exif_sfr_columns = in->sfr_columns;
    d->camera_exif_sfr_rows = in->sfr_rows;
    memcpy(d->camera_exif_sfr_names, in->sfr_names,
           sizeof(d->camera_exif_sfr_names));
    memcpy(d->camera_exif_sfr_num, in->sfr_num,
           sizeof(d->camera_exif_sfr_num));
    memcpy(d->camera_exif_sfr_den, in->sfr_den,
           sizeof(d->camera_exif_sfr_den));
    d->camera_exif_ext14_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext14(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext14 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext14_set) return 0;
    out->set = 1;
    out->subfile_type = d->camera_exif_subfile_type;
    out->cell_width = d->camera_exif_cell_width;
    out->cell_length = d->camera_exif_cell_length;
    out->x_position_num = d->camera_exif_x_position_num;
    out->x_position_den = d->camera_exif_x_position_den;
    out->y_position_num = d->camera_exif_y_position_num;
    out->y_position_den = d->camera_exif_y_position_den;
    out->gray_response_unit = d->camera_exif_gray_response_unit;
    out->predictor = d->camera_exif_predictor;
    out->ink_set = d->camera_exif_ink_set;
    out->number_of_inks = d->camera_exif_number_of_inks;
    memcpy(out->target_printer, d->camera_exif_target_printer, 32);
    out->sfr_columns = d->camera_exif_sfr_columns;
    out->sfr_rows = d->camera_exif_sfr_rows;
    memcpy(out->sfr_names, d->camera_exif_sfr_names,
           sizeof(out->sfr_names));
    memcpy(out->sfr_num, d->camera_exif_sfr_num,
           sizeof(out->sfr_num));
    memcpy(out->sfr_den, d->camera_exif_sfr_den,
           sizeof(out->sfr_den));
    out->exif_frames = d->camera_exif_ext14_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext14(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext14_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase20: ext15 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext15(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext15 *in) {
    int e, any, i, ch, has_close = 0;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->gray_curve_count &&
        in->gray_curve_count != 2 && in->gray_curve_count != 4 &&
        in->gray_curve_count != 8 && in->gray_curve_count != 16)
        return -UK_DV_EINVAL;
    for (i = 0; i < 16; i++) {
        if (i < (int)in->gray_curve_count) {
            if (i && in->gray_curve[i] < in->gray_curve[i - 1])
                return -UK_DV_EINVAL; /* 单调不减 */
        } else if (in->gray_curve[i])
            return -UK_DV_EINVAL; /* count 后隐藏项拒 */
    }
    if (in->transfer_count && in->transfer_count != 768)
        return -UK_DV_EINVAL;
    if (in->transfer_count)
        for (ch = 0; ch < 3; ch++)
            for (i = 1; i < 256; i++)
                if (in->transfer_function[ch * 256 + i] <
                    in->transfer_function[ch * 256 + i - 1])
                    return -UK_DV_EINVAL; /* 每通道单调不减 */
    if (in->colormap_entries &&
        (in->colormap_entries < 2 || in->colormap_entries > 64 ||
         (in->colormap_entries & (in->colormap_entries - 1))))
        return -UK_DV_EINVAL;
    for (i = (int)(in->colormap_entries * 3); i < 192; i++)
        if (in->colormap[i]) return -UK_DV_EINVAL; /* 隐藏项拒 */
    if (in->sample_format_count > 4) return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) {
        if (i < (int)in->sample_format_count) {
            if (in->sample_format[i] < 1 ||
                in->sample_format[i] > 6)
                return -UK_DV_EINVAL;
        } else if (in->sample_format[i])
            return -UK_DV_EINVAL; /* count 后隐藏项拒 */
    }
    any = in->transfer_range[0] || in->transfer_range[1] ||
          in->transfer_range[2] || in->transfer_range[3] ||
          in->transfer_range[4] || in->transfer_range[5];
    if (any)
        for (i = 0; i < 3; i++)
            if (in->transfer_range[i * 2] >=
                in->transfer_range[i * 2 + 1])
                return -UK_DV_EINVAL; /* 三对 lo<hi */
    if (in->xml_packet_len > 256) return -UK_DV_EINVAL;
    if (in->xml_packet_len) {
        if (in->xml_packet[0] != '<' ||
            in->xml_packet[in->xml_packet_len - 1] != '>')
            return -UK_DV_EINVAL;
        for (i = 0; i < (int)in->xml_packet_len; i++) {
            uint8_t c = in->xml_packet[i];
            if (!(c == '\t' || c == '\r' || c == '\n' ||
                  (c >= 0x20 && c < 0x7F)))
                return -UK_DV_EINVAL;
            if (c == '<' && i + 1 < (int)in->xml_packet_len &&
                in->xml_packet[i + 1] == '/')
                has_close = 1;
        }
        if (!has_close &&
            !(in->xml_packet_len >= 2 &&
              in->xml_packet[in->xml_packet_len - 2] == '/'))
            return -UK_DV_EINVAL; /* 须闭合标签或自闭合 */
    }
    for (i = (int)in->xml_packet_len; i < 256; i++)
        if (in->xml_packet[i]) return -UK_DV_EINVAL; /* 隐藏字节拒 */
    any = in->gray_curve_count || in->transfer_count ||
          in->colormap_entries || in->sample_format_count || any ||
          in->xml_packet_len;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext15_set = 1;
    d->camera_exif_gray_curve_count = in->gray_curve_count;
    memcpy(d->camera_exif_gray_curve, in->gray_curve,
           sizeof(d->camera_exif_gray_curve));
    d->camera_exif_transfer_count = in->transfer_count;
    memcpy(d->camera_exif_transfer_function,
           in->transfer_function,
           sizeof(d->camera_exif_transfer_function));
    d->camera_exif_colormap_entries = in->colormap_entries;
    memcpy(d->camera_exif_colormap, in->colormap,
           sizeof(d->camera_exif_colormap));
    d->camera_exif_sample_format_count = in->sample_format_count;
    memcpy(d->camera_exif_sample_format, in->sample_format,
           sizeof(d->camera_exif_sample_format));
    memcpy(d->camera_exif_transfer_range, in->transfer_range,
           sizeof(d->camera_exif_transfer_range));
    d->camera_exif_xml_packet_len = in->xml_packet_len;
    memcpy(d->camera_exif_xml_packet, in->xml_packet,
           sizeof(d->camera_exif_xml_packet));
    d->camera_exif_ext15_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext15(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext15 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext15_set) return 0;
    out->set = 1;
    out->gray_curve_count = d->camera_exif_gray_curve_count;
    memcpy(out->gray_curve, d->camera_exif_gray_curve,
           sizeof(out->gray_curve));
    out->transfer_count = d->camera_exif_transfer_count;
    memcpy(out->transfer_function,
           d->camera_exif_transfer_function,
           sizeof(out->transfer_function));
    out->colormap_entries = d->camera_exif_colormap_entries;
    memcpy(out->colormap, d->camera_exif_colormap,
           sizeof(out->colormap));
    out->sample_format_count = d->camera_exif_sample_format_count;
    memcpy(out->sample_format, d->camera_exif_sample_format,
           sizeof(out->sample_format));
    memcpy(out->transfer_range, d->camera_exif_transfer_range,
           sizeof(out->transfer_range));
    out->xml_packet_len = d->camera_exif_xml_packet_len;
    memcpy(out->xml_packet, d->camera_exif_xml_packet,
           sizeof(out->xml_packet));
    out->exif_frames = d->camera_exif_ext15_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext15(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext15_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase21: ext16 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext16(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext16 *in) {
    int e, any, i;
    size_t il;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->rows_per_strip > 1000000) return -UK_DV_EINVAL;
    if (in->min_count > 4 || in->max_count > 4)
        return -UK_DV_EINVAL;
    if (in->min_count && in->max_count &&
        in->min_count != in->max_count) return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) {
        if (i >= (int)in->min_count && in->min_sample[i])
            return -UK_DV_EINVAL; /* count 后隐藏项拒 */
        if (i >= (int)in->max_count && in->max_sample[i])
            return -UK_DV_EINVAL;
        if (i < (int)in->min_count && i < (int)in->max_count &&
            in->min_sample[i] > in->max_sample[i])
            return -UK_DV_EINVAL; /* 逐项 min<=max */
    }
    if (in->t4_options < -1 ||
        (in->t4_options >= 0 && (in->t4_options & ~7)))
        return -UK_DV_EINVAL; /* T4 保留位拒 */
    if (in->t6_options < -1 ||
        (in->t6_options >= 0 && (in->t6_options & ~2)))
        return -UK_DV_EINVAL; /* T6 保留位拒 */
    if (!!in->tile_width != !!in->tile_length)
        return -UK_DV_EINVAL; /* 瓷砖宽长同零同正 */
    if (in->tile_width &&
        (in->tile_width % 16 || in->tile_length % 16 ||
         in->tile_width > 65520 || in->tile_length > 65520))
        return -UK_DV_EINVAL;
    il = 0;
    while (il < 64 && in->ink_names[il]) {
        uint8_t c = (uint8_t)in->ink_names[il];
        if (c < 0x20 || c >= 0x7F) return -UK_DV_EINVAL;
        il++;
    }
    if (il == 64) return -UK_DV_EINVAL; /* 未终止拒 */
    any = in->dot_range[0] || in->dot_range[1];
    if (any && (in->dot_range[0] >= in->dot_range[1] ||
                in->dot_range[1] > 255))
        return -UK_DV_EINVAL;
    if (in->extra_count > 4) return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) {
        if (i < (int)in->extra_count) {
            if (in->extra_samples[i] > 2) return -UK_DV_EINVAL;
        } else if (in->extra_samples[i])
            return -UK_DV_EINVAL; /* count 后隐藏项拒 */
    }
    any = in->rows_per_strip || in->min_count || in->max_count ||
          in->t4_options >= 0 || in->t6_options >= 0 ||
          in->tile_width || il || any || in->extra_count;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext16_set = 1;
    d->camera_exif_rows_per_strip = in->rows_per_strip;
    d->camera_exif_min_count = in->min_count;
    d->camera_exif_max_count = in->max_count;
    memcpy(d->camera_exif_min_sample, in->min_sample,
           sizeof(d->camera_exif_min_sample));
    memcpy(d->camera_exif_max_sample, in->max_sample,
           sizeof(d->camera_exif_max_sample));
    d->camera_exif_t4_options = in->t4_options;
    d->camera_exif_t6_options = in->t6_options;
    d->camera_exif_tile_width = in->tile_width;
    d->camera_exif_tile_length = in->tile_length;
    memcpy(d->camera_exif_ink_names, in->ink_names, 64);
    memcpy(d->camera_exif_dot_range, in->dot_range,
           sizeof(d->camera_exif_dot_range));
    d->camera_exif_extra_count = in->extra_count;
    memcpy(d->camera_exif_extra_samples, in->extra_samples,
           sizeof(d->camera_exif_extra_samples));
    d->camera_exif_ext16_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext16(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext16 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->t4_options = -1; out->t6_options = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext16_set) return 0;
    out->set = 1;
    out->rows_per_strip = d->camera_exif_rows_per_strip;
    out->min_count = d->camera_exif_min_count;
    out->max_count = d->camera_exif_max_count;
    memcpy(out->min_sample, d->camera_exif_min_sample,
           sizeof(out->min_sample));
    memcpy(out->max_sample, d->camera_exif_max_sample,
           sizeof(out->max_sample));
    out->t4_options = d->camera_exif_t4_options;
    out->t6_options = d->camera_exif_t6_options;
    out->tile_width = d->camera_exif_tile_width;
    out->tile_length = d->camera_exif_tile_length;
    memcpy(out->ink_names, d->camera_exif_ink_names, 64);
    memcpy(out->dot_range, d->camera_exif_dot_range,
           sizeof(out->dot_range));
    out->extra_count = d->camera_exif_extra_count;
    memcpy(out->extra_samples, d->camera_exif_extra_samples,
           sizeof(out->extra_samples));
    out->exif_frames = d->camera_exif_ext16_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext16(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext16_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase22: ext17 set/get/clear (校验口径见头文件) */
static int uk_dv_exif_double_finite(double v) {
    uint64_t bits; memcpy(&bits, &v, 8);
    return ((bits >> 52) & 0x7FF) != 0x7FF; /* NaN/Inf 拒 */
}
int uk_dv_camera_set_exif_ext17(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext17 *in) {
    int e, any, i;
    size_t il;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->smin_count > 4 || in->smax_count > 4)
        return -UK_DV_EINVAL;
    if (in->smin_count && in->smax_count &&
        in->smin_count != in->smax_count) return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) {
        if (i < (int)in->smin_count) {
            if (!uk_dv_exif_double_finite(in->smin_sample[i]))
                return -UK_DV_EINVAL;
        } else if (in->smin_sample[i] != 0.0)
            return -UK_DV_EINVAL; /* count 后隐藏项拒 */
        if (i < (int)in->smax_count) {
            if (!uk_dv_exif_double_finite(in->smax_sample[i]))
                return -UK_DV_EINVAL;
        } else if (in->smax_sample[i] != 0.0)
            return -UK_DV_EINVAL;
        if (i < (int)in->smin_count && i < (int)in->smax_count &&
            in->smin_sample[i] > in->smax_sample[i])
            return -UK_DV_EINVAL; /* 逐项 smin<=smax */
    }
    if (in->jpeg_proc < -1 ||
        (in->jpeg_proc >= 0 && in->jpeg_proc != 1 &&
         in->jpeg_proc != 14))
        return -UK_DV_EINVAL; /* JPEGProc 仅 1/14 */
    if (in->jpeg_restart_interval < -1 ||
        in->jpeg_restart_interval > 65535)
        return -UK_DV_EINVAL;
    if (in->predictor_count > 4 ||
        in->point_transform_count > 4) return -UK_DV_EINVAL;
    if (in->predictor_count && in->point_transform_count &&
        in->predictor_count != in->point_transform_count)
        return -UK_DV_EINVAL;
    for (i = 0; i < 4; i++) {
        if (i < (int)in->predictor_count) {
            if (in->lossless_predictors[i] < 1 ||
                in->lossless_predictors[i] > 7)
                return -UK_DV_EINVAL;
        } else if (in->lossless_predictors[i])
            return -UK_DV_EINVAL; /* count 后隐藏项拒 */
        if (i < (int)in->point_transform_count) {
            if (in->point_transforms[i] > 15)
                return -UK_DV_EINVAL;
        } else if (in->point_transforms[i])
            return -UK_DV_EINVAL;
    }
    if (in->indexed < -1 ||
        (in->indexed >= 0 && in->indexed != 1))
        return -UK_DV_EINVAL; /* Indexed 仅 1 */
    il = 0;
    while (il < 64 && in->opi_proxy[il]) {
        uint8_t c = (uint8_t)in->opi_proxy[il];
        if (c < 0x20 || c >= 0x7F) return -UK_DV_EINVAL;
        il++;
    }
    if (il == 64) return -UK_DV_EINVAL; /* 未终止拒 */
    any = in->smin_count || in->smax_count ||
          in->jpeg_proc >= 0 || in->jpeg_restart_interval >= 0 ||
          in->predictor_count || in->point_transform_count ||
          in->indexed >= 0 || il;
    if (!any) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext17_set = 1;
    d->camera_exif_smin_count = in->smin_count;
    d->camera_exif_smax_count = in->smax_count;
    memcpy(d->camera_exif_smin_sample, in->smin_sample,
           sizeof(d->camera_exif_smin_sample));
    memcpy(d->camera_exif_smax_sample, in->smax_sample,
           sizeof(d->camera_exif_smax_sample));
    d->camera_exif_jpeg_proc = in->jpeg_proc;
    d->camera_exif_jpeg_restart = in->jpeg_restart_interval;
    d->camera_exif_predictor_count = in->predictor_count;
    memcpy(d->camera_exif_lossless_predictors,
           in->lossless_predictors,
           sizeof(d->camera_exif_lossless_predictors));
    d->camera_exif_point_transform_count =
        in->point_transform_count;
    memcpy(d->camera_exif_point_transforms, in->point_transforms,
           sizeof(d->camera_exif_point_transforms));
    d->camera_exif_indexed = in->indexed;
    memcpy(d->camera_exif_opi_proxy, in->opi_proxy, 64);
    d->camera_exif_ext17_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext17(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext17 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->jpeg_proc = -1; out->jpeg_restart_interval = -1;
    out->indexed = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext17_set) return 0;
    out->set = 1;
    out->smin_count = d->camera_exif_smin_count;
    out->smax_count = d->camera_exif_smax_count;
    memcpy(out->smin_sample, d->camera_exif_smin_sample,
           sizeof(out->smin_sample));
    memcpy(out->smax_sample, d->camera_exif_smax_sample,
           sizeof(out->smax_sample));
    out->jpeg_proc = d->camera_exif_jpeg_proc;
    out->jpeg_restart_interval = d->camera_exif_jpeg_restart;
    out->predictor_count = d->camera_exif_predictor_count;
    memcpy(out->lossless_predictors,
           d->camera_exif_lossless_predictors,
           sizeof(out->lossless_predictors));
    out->point_transform_count =
        d->camera_exif_point_transform_count;
    memcpy(out->point_transforms, d->camera_exif_point_transforms,
           sizeof(out->point_transforms));
    out->indexed = d->camera_exif_indexed;
    memcpy(out->opi_proxy, d->camera_exif_opi_proxy, 64);
    out->exif_frames = d->camera_exif_ext17_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext17(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext17_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase23: ext18 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext18(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext18 *in) {
    int e; uint32_t i;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->clip_path_len > 128) return -UK_DV_EINVAL;
    for (i = in->clip_path_len; i < 128; i++)
        if (in->clip_path[i]) return -UK_DV_EINVAL; /* 隐藏字节拒 */
    if (!in->clip_path_len) return -UK_DV_EINVAL; /* 须 ClipPath */
    if (!in->x_clip_path_units ||
        in->x_clip_path_units > 1000000)
        return -UK_DV_EINVAL; /* X 单位必填联动 */
    if (in->y_clip_path_units > 1000000)
        return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext18_set = 1;
    memcpy(d->camera_exif_clip_path, in->clip_path, 128);
    d->camera_exif_clip_path_len = in->clip_path_len;
    d->camera_exif_x_clip_units = in->x_clip_path_units;
    d->camera_exif_y_clip_units = in->y_clip_path_units;
    d->camera_exif_ext18_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext18(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext18 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext18_set) return 0;
    out->set = 1;
    memcpy(out->clip_path, d->camera_exif_clip_path, 128);
    out->clip_path_len = d->camera_exif_clip_path_len;
    out->x_clip_path_units = d->camera_exif_x_clip_units;
    out->y_clip_path_units = d->camera_exif_y_clip_units;
    out->exif_frames = d->camera_exif_ext18_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext18(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext18_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase24: ext19 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext19(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext19 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->security_classification &&
        !strchr("CRSTU", in->security_classification))
        return -UK_DV_EINVAL; /* 仅 C/R/S/T/U */
    if (uk_dv_exif_printable_ok(in->image_history, 128) < 0)
        return -UK_DV_EINVAL;
    if ((in->standard_id[0] || in->standard_id[1] ||
         in->standard_id[2] || in->standard_id[3]) &&
        !(in->standard_id[0] == 1 && !in->standard_id[1] &&
          !in->standard_id[2] && !in->standard_id[3]))
        return -UK_DV_EINVAL; /* StandardID 须恰 1.0.0.0 */
    if (!in->image_number && !in->security_classification &&
        !in->image_history[0] && !in->standard_id[0])
        return -UK_DV_EINVAL; /* 至少一项在场 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext19_set = 1;
    d->camera_exif_image_number = in->image_number;
    d->camera_exif_security_classification =
        in->security_classification;
    memcpy(d->camera_exif_image_history, in->image_history, 128);
    memcpy(d->camera_exif_standard_id, in->standard_id, 4);
    d->camera_exif_ext19_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext19(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext19 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext19_set) return 0;
    out->set = 1;
    out->image_number = d->camera_exif_image_number;
    out->security_classification =
        d->camera_exif_security_classification;
    memcpy(out->image_history, d->camera_exif_image_history, 128);
    memcpy(out->standard_id, d->camera_exif_standard_id, 4);
    out->exif_frames = d->camera_exif_ext19_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext19(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext19_clear_state(d); /* 真删单源 */
    return 0;
}
int uk_dv_camera_encode_configure(uk_dv *d, uint32_t cam_id,
                                  uint32_t format, uint32_t quality,
                                  uint32_t bitrate_kbps, uint32_t fps) {
    int e;
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    if (format != UK_DV_CAMERA_ENC_JPEG &&
        format != UK_DV_CAMERA_ENC_H264) return -UK_DV_EINVAL;
    if (format == UK_DV_CAMERA_ENC_JPEG) {
        if (quality < 1 || quality > 100 || bitrate_kbps || fps)
            return -UK_DV_ERANGE;
    } else {
        if (quality || bitrate_kbps < 64 || bitrate_kbps > 50000 ||
            fps < 1 || fps > 60) return -UK_DV_ERANGE;
    }
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1 && !d->host.camera_encode) return -UK_DV_ENOSYS;
    if (e == 0 && format == UK_DV_CAMERA_ENC_H264)
        return -UK_DV_ENOSYS; /* 虚拟无 H.264 编码器, 不冒充 */
    d->camera_enc_configured = 1; d->camera_enc_format = format;
    d->camera_enc_quality = quality;
    d->camera_enc_bitrate = bitrate_kbps; d->camera_enc_fps = fps;
    d->camera_enc_frames = 0; d->camera_enc_bytes = 0;
    return 0;
}
int uk_dv_camera_get_encode_config(uk_dv *d, uint32_t cam_id,
                                   uk_dv_camera_encode_config *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    open = d->camera_open == (int32_t)cam_id;
    out->configured = open && d->camera_enc_configured;
    out->format = out->configured ? d->camera_enc_format : 0;
    out->quality = out->configured ? d->camera_enc_quality : 0;
    out->bitrate_kbps = out->configured ? d->camera_enc_bitrate : 0;
    out->fps = out->configured ? d->camera_enc_fps : 0;
    out->frames = out->configured ? d->camera_enc_frames : 0;
    out->bytes = out->configured ? d->camera_enc_bytes : 0;
    return 0;
}
int uk_dv_camera_encode_clear(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    d->camera_enc_configured = 0; d->camera_enc_format = 0;
    d->camera_enc_quality = 0; d->camera_enc_bitrate = 0;
    d->camera_enc_fps = 0;
    d->camera_enc_frames = 0; d->camera_enc_bytes = 0;
    return 0;
}
int uk_dv_camera_encode(uk_dv *d, uint32_t cam_id, uint32_t w,
                        uint32_t h, uint8_t *out, size_t cap,
                        int *is_real) {
    int e, r;
    if (!d || d->camera_open != (int32_t)cam_id ||
        !d->camera_enc_configured || !out) return -UK_DV_EINVAL;
    if (w < 16 || w > 1920 || h < 16 || h > 1080)
        return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        /* DEVICE-HAL phase5: 元数据已设但无宿主回调应用,
         * 不拿宿主字节冒充带 EXIF */
        if (d->camera_exif_set || d->camera_exif_ext_set ||
            d->camera_exif_ext2_set || d->camera_exif_ext3_set ||
            d->camera_exif_ext4_set || d->camera_exif_ext5_set ||
            d->camera_exif_ext6_set || d->camera_exif_ext7_set ||
            d->camera_exif_ext8_set || d->camera_exif_ext9_set ||
            d->camera_exif_ext10_set || d->camera_exif_ext11_set ||
            d->camera_exif_ext12_set ||
            d->camera_exif_ext13_set ||
            d->camera_exif_ext14_set ||
            d->camera_exif_ext15_set ||
            d->camera_exif_ext16_set ||
            d->camera_exif_ext17_set ||
            d->camera_exif_ext18_set ||
            d->camera_exif_ext19_set)
            return -UK_DV_ENOSYS; /* DEVICE-HAL phase6-24 同面 */
        if (!d->host.camera_encode) return -UK_DV_ENOSYS;
        r = d->host.camera_encode(d->host.user, cam_id,
            d->camera_enc_format, w, h, d->camera_enc_quality,
            d->camera_enc_bitrate, d->camera_enc_fps, out, cap);
        if (r < 0) return r; /* 宿主拒绝透传, 不计数 */
        if (r == 0 || (size_t)r > cap) return -UK_DV_EIO;
    } else {
        uint8_t *rgb;
        if (d->camera_enc_format != UK_DV_CAMERA_ENC_JPEG)
            return -UK_DV_ENOSYS;
        rgb = (uint8_t *)malloc((size_t)w * h * 3);
        if (!rgb) return -UK_DV_EIO;
        r = uk_dv_camera_capture(d, cam_id, w, h, rgb,
                                 (size_t)w * h * 3, NULL);
        if (r > 0 && (d->camera_exif_set ||
                      d->camera_exif_ext_set ||
                      d->camera_exif_ext2_set ||
                      d->camera_exif_ext3_set ||
                      d->camera_exif_ext4_set ||
                      d->camera_exif_ext5_set ||
                      d->camera_exif_ext6_set ||
                      d->camera_exif_ext7_set ||
                      d->camera_exif_ext8_set ||
                      d->camera_exif_ext9_set ||
                      d->camera_exif_ext10_set ||
                      d->camera_exif_ext11_set ||
                      d->camera_exif_ext12_set ||
                      d->camera_exif_ext13_set ||
                      d->camera_exif_ext14_set ||
                      d->camera_exif_ext15_set ||
                      d->camera_exif_ext16_set ||
                      d->camera_exif_ext17_set ||
                      d->camera_exif_ext18_set ||
                      d->camera_exif_ext19_set)) {
            /* DEVICE-HAL phase5: APP1 Exif + 缩略图注入 */
            size_t app1_len = 0;
            uint8_t *app1 = uk_dv_exif_build(
                d, rgb, w, h, d->camera_enc_quality, &app1_len);
            if (!app1) r = -UK_DV_ERANGE; /* APP1 超段上限明示 */
            else {
                r = uk_dv_jpeg_encode_rgb(rgb, w, h,
                                          d->camera_enc_quality,
                                          app1, app1_len, out, cap);
                free(app1);
            }
        } else if (r > 0) {
            r = uk_dv_jpeg_encode_rgb(rgb, w, h,
                                      d->camera_enc_quality,
                                      NULL, 0, out, cap);
        }
        free(rgb);
        if (r < 0) return r; /* ERANGE 不截断, 不计数 */
    }
    d->camera_enc_frames++; d->camera_enc_bytes += (uint64_t)r;
    if (e == 0 && d->camera_exif_set) d->camera_exif_frames++;
    if (e == 0 && d->camera_exif_ext_set)
        d->camera_exif_ext_frames++; /* DEVICE-HAL phase6 */
    if (e == 0 && d->camera_exif_ext2_set)
        d->camera_exif_ext2_frames++; /* DEVICE-HAL phase7 */
    if (e == 0 && d->camera_exif_ext3_set)
        d->camera_exif_ext3_frames++; /* DEVICE-HAL phase8 */
    if (e == 0 && d->camera_exif_ext4_set)
        d->camera_exif_ext4_frames++; /* DEVICE-HAL phase9 */
    if (e == 0 && d->camera_exif_ext5_set)
        d->camera_exif_ext5_frames++; /* DEVICE-HAL phase10 */
    if (e == 0 && d->camera_exif_ext6_set)
        d->camera_exif_ext6_frames++; /* DEVICE-HAL phase11 */
    if (e == 0 && d->camera_exif_ext7_set)
        d->camera_exif_ext7_frames++; /* DEVICE-HAL phase12 */
    if (e == 0 && d->camera_exif_ext8_set)
        d->camera_exif_ext8_frames++; /* DEVICE-HAL phase13 */
    if (e == 0 && d->camera_exif_ext9_set)
        d->camera_exif_ext9_frames++; /* DEVICE-HAL phase14 */
    if (e == 0 && d->camera_exif_ext10_set)
        d->camera_exif_ext10_frames++; /* DEVICE-HAL phase15 */
    if (e == 0 && d->camera_exif_ext11_set)
        d->camera_exif_ext11_frames++; /* DEVICE-HAL phase16 */
    if (e == 0 && d->camera_exif_ext12_set)
        d->camera_exif_ext12_frames++; /* DEVICE-HAL phase17 */
    if (e == 0 && d->camera_exif_ext13_set)
        d->camera_exif_ext13_frames++; /* DEVICE-HAL phase18 */
    if (e == 0 && d->camera_exif_ext14_set)
        d->camera_exif_ext14_frames++; /* DEVICE-HAL phase19 */
    if (e == 0 && d->camera_exif_ext15_set)
        d->camera_exif_ext15_frames++; /* DEVICE-HAL phase20 */
    if (e == 0 && d->camera_exif_ext16_set)
        d->camera_exif_ext16_frames++; /* DEVICE-HAL phase21 */
    if (e == 0 && d->camera_exif_ext17_set)
        d->camera_exif_ext17_frames++; /* DEVICE-HAL phase22 */
    if (e == 0 && d->camera_exif_ext18_set)
        d->camera_exif_ext18_frames++; /* DEVICE-HAL phase23 */
    if (e == 0 && d->camera_exif_ext19_set)
        d->camera_exif_ext19_frames++; /* DEVICE-HAL phase24 */
    /* MACHINE-DIRECT phase10: 编码完成本身记账 (虚拟档另有
     * 内层虚拟 capture 的 phase9 simulate, 两面各记一次) */
    uk_dv_route_note(e == 1);
    return r;
}
int uk_dv_camera_stream_start(uk_dv *d, uint32_t cam_id, uint32_t w,
                              uint32_t h, uint32_t fps) {
    int e;
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    if (w < 16 || w > 1920 || h < 16 || h > 1080)
        return -UK_DV_EINVAL;
    if (fps < 1 || fps > 60) return -UK_DV_ERANGE;
    if (d->camera_stream_active) return -UK_DV_EBUSY;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不冒充已启流 */
    d->camera_stream_active = 1;
    d->camera_stream_w = w; d->camera_stream_h = h;
    d->camera_stream_fps = fps; d->camera_stream_frames = 0;
    d->camera_stream_last_ts = 0;
    return 0;
}
int uk_dv_camera_stream_next(uk_dv *d, uint32_t cam_id, uint8_t *rgb,
                             size_t cap, int64_t *timestamp_ms,
                             int *is_real) {
    int r; int64_t ts;
    if (!d || d->camera_open != (int32_t)cam_id ||
        !d->camera_stream_active) return -UK_DV_EINVAL;
    r = uk_dv_camera_preview(d, cam_id, d->camera_stream_w,
                             d->camera_stream_h, rgb, cap, is_real);
    if (r < 0) return r;
    ts = (int64_t)(d->camera_stream_frames * 1000u /
                   d->camera_stream_fps); /* 模型时钟单调 */
    d->camera_stream_last_ts = ts;
    d->camera_stream_frames++;
    if (timestamp_ms) *timestamp_ms = ts;
    return r;
}
int uk_dv_camera_stream_stop(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id ||
        !d->camera_stream_active) return -UK_DV_EINVAL;
    d->camera_stream_active = 0; /* 真删流状态 */
    d->camera_stream_w = 0; d->camera_stream_h = 0;
    d->camera_stream_fps = 0; d->camera_stream_frames = 0;
    d->camera_stream_last_ts = 0;
    return 0;
}
int uk_dv_camera_get_stream_info(uk_dv *d, uint32_t cam_id,
                                 uk_dv_camera_stream_info *out) {
    int active;
    if (!d || !out) return -UK_DV_EINVAL;
    active = d->camera_open == (int32_t)cam_id &&
             d->camera_stream_active;
    out->active = active;
    out->width = active ? d->camera_stream_w : 0;
    out->height = active ? d->camera_stream_h : 0;
    out->fps = active ? d->camera_stream_fps : 0;
    out->frames = active ? d->camera_stream_frames : 0;
    out->last_timestamp_ms = active ? d->camera_stream_last_ts : 0;
    return 0;
}
int uk_dv_sensor_count(uk_dv *d, int *is_real) {
    int e;
    if (!d) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_SENSOR);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    return UK_DV_SENSOR_N; /* 真档同六类面, 值来自宿主 */
}
int uk_dv_sensor_set_virtual(uk_dv *d, uint32_t id, const float xyz[3]) {
    if (!d || !xyz || id >= UK_DV_SENSOR_N) return -UK_DV_EINVAL;
    memcpy(d->sensor_v[id], xyz, sizeof(d->sensor_v[id]));
    d->sensor_v_mask |= 1u << id; return 0;
}
int uk_dv_sensor_clear_virtual(uk_dv *d, uint32_t id) {
    if (!d || id >= UK_DV_SENSOR_N) return -UK_DV_EINVAL;
    d->sensor_v_mask &= ~(1u << id); /* 真删覆盖, 回确定性画像 */
    memset(d->sensor_v[id], 0, sizeof(d->sensor_v[id]));
    return 0;
}
int uk_dv_sensor_read(uk_dv *d, uint32_t id, float xyz[3],
                      int64_t *time_ms, int *is_real) {
    static const float base[UK_DV_SENSOR_N][3] = {
        {0.0f, 0.0f, 9.80665f}, /* accel 静止重力 */
        {0.0f, 0.0f, 0.0f},     /* gyro */
        {25.0f, 0.0f, -40.0f},  /* mag uT */
        {300.0f, 0.0f, 0.0f},   /* light lux */
        {5.0f, 0.0f, 0.0f},     /* proximity cm 远 */
        {1013.25f, 0.0f, 0.0f}  /* pressure hPa */
    };
    int e, r;
    if (!d || !xyz || id >= UK_DV_SENSOR_N) return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_SENSOR);
    if (e < 0) return e;
    if (is_real) *is_real = e;
    if (e == 1) {
        int64_t t = 0;
        r = d->host.sensor_read(d->host.user, id, xyz, &t);
        if (r < 0) return r;
        if (t < d->sensor_last_time) t = d->sensor_last_time; /* 单调 */
        d->sensor_last_time = t;
        if (time_ms) *time_ms = t;
        uk_dv_route_note(1); /* phase9 真传感器宿主真完成 */
    } else {
        int64_t period = 20, t; /* 缺省 50Hz; 启用后按启用周期 */
        if (d->sensor_v_mask & (1u << id))
            memcpy(xyz, d->sensor_v[id], sizeof(d->sensor_v[id]));
        else {
            memcpy(xyz, base[id], sizeof(base[id]));
            xyz[0] += (float)(d->sensor_seq % 7) * 0.001f;
        }
        if ((d->sensor_enabled_mask & (1u << id)) &&
            d->sensor_rate[id])
            period = 1000 / (int64_t)d->sensor_rate[id];
        if (period < 1) period = 1;
        d->sensor_seq++;
        t = (int64_t)d->sensor_seq * period;
        if (t <= d->sensor_last_time) t = d->sensor_last_time + period;
        d->sensor_last_time = t;
        if (time_ms) *time_ms = t;
    }
    /* DEVICE-HAL phase2: 校准偏移真/虚拟同源应用, 采样计数 */
    if (d->sensor_calib_mask & (1u << id)) {
        xyz[0] += d->sensor_calib[id][0];
        xyz[1] += d->sensor_calib[id][1];
        xyz[2] += d->sensor_calib[id][2];
    }
    d->sensor_samples[id]++;
    if (e == 0) uk_dv_route_note(0); /* phase9 虚拟传感器真完成 */
    return 0;
}
/* ---- DEVICE-HAL phase2 传感器启用/批量/唤醒/校准 ---- */
int uk_dv_sensor_enable(uk_dv *d, uint32_t id, uint32_t rate_hz,
                        int wakeup) {
    int e; uint32_t actual = rate_hz; int negotiated = 0;
    if (!d || id >= UK_DV_SENSOR_N) return -UK_DV_EINVAL;
    if (rate_hz < 1 || rate_hz > 200) return -UK_DV_ERANGE;
    e = uk_dv_effective(d, UK_DV_SENSOR);
    if (e < 0) return e; /* REAL 无宿主/无权限不回退虚拟启用 */
    /* DEVICE-HAL phase3 速率协商: 虚拟确定性支持全档实际=请求;
     * 真档有回调取宿主实际 (拒绝/坏实际值不启用不入账), 无回调
     * 实际=请求但 negotiated=0 明示未协商不冒充。 */
    if (e == 0) negotiated = 1;
    else if (d->host.sensor_set_rate) {
        int r = d->host.sensor_set_rate(d->host.user, id, rate_hz,
                                        !!wakeup, &actual);
        if (r < 0) return r;
        if (actual < 1 || actual > 200) return -UK_DV_EIO;
        negotiated = 1;
    }
    d->sensor_enabled_mask |= 1u << id;
    d->sensor_rate[id] = actual;
    d->sensor_req_rate[id] = rate_hz;
    if (negotiated) d->sensor_nego_mask |= 1u << id;
    else d->sensor_nego_mask &= ~(1u << id);
    if (wakeup) d->sensor_wakeup_mask |= 1u << id;
    else d->sensor_wakeup_mask &= ~(1u << id);
    /* MACHINE-DIRECT phase10: 虚拟确定性协商/真档宿主协商
     * 真完成才记; 真档无回调 negotiated=0 未协商不记 */
    if (negotiated) uk_dv_route_note(e == 1);
    return 0;
}
int uk_dv_sensor_disable(uk_dv *d, uint32_t id) {
    if (!d || id >= UK_DV_SENSOR_N ||
        !(d->sensor_enabled_mask & (1u << id)))
        return -UK_DV_EINVAL;
    d->sensor_enabled_mask &= ~(1u << id);
    d->sensor_wakeup_mask &= ~(1u << id);
    d->sensor_rate[id] = 0;
    d->sensor_req_rate[id] = 0; /* phase3: 协商状态随禁用真删 */
    d->sensor_nego_mask &= ~(1u << id);
    return 0;
}
int uk_dv_sensor_get_info(uk_dv *d, uint32_t id,
                          uk_dv_sensor_info *out) {
    if (!d || !out || id >= UK_DV_SENSOR_N) return -UK_DV_EINVAL;
    out->enabled = !!(d->sensor_enabled_mask & (1u << id));
    out->rate_hz = out->enabled ? d->sensor_rate[id] : 0;
    out->wakeup = out->enabled &&
                  !!(d->sensor_wakeup_mask & (1u << id));
    out->calibrated = !!(d->sensor_calib_mask & (1u << id));
    out->samples = d->sensor_samples[id];
    out->requested_rate_hz = out->enabled ? d->sensor_req_rate[id] : 0;
    out->negotiated = out->enabled &&
                      !!(d->sensor_nego_mask & (1u << id));
    return 0;
}
int uk_dv_sensor_batch(uk_dv *d, uint32_t id, uint32_t count,
                       float *xyz_out, int64_t *times_ms,
                       int *is_real) {
    uint32_t i; int r, real = 0;
    if (!d || !xyz_out || !times_ms || id >= UK_DV_SENSOR_N ||
        !(d->sensor_enabled_mask & (1u << id)))
        return -UK_DV_EINVAL;
    if (count < 1 || count > 64) return -UK_DV_ERANGE;
    for (i = 0; i < count; i++) {
        r = uk_dv_sensor_read(d, id, xyz_out + (size_t)i * 3,
                              &times_ms[i], &real);
        if (r < 0) return r;
        /* 批量严格单调: 宿主同戳 +1ms 修复 (模型口径明示) */
        if (i && times_ms[i] <= times_ms[i - 1]) {
            times_ms[i] = times_ms[i - 1] + 1;
            if (times_ms[i] > d->sensor_last_time)
                d->sensor_last_time = times_ms[i];
        }
    }
    if (is_real) *is_real = real;
    return (int)count;
}
int uk_dv_sensor_set_calibration(uk_dv *d, uint32_t id,
                                 const float offset[3]) {
    int i;
    if (!d || !offset || id >= UK_DV_SENSOR_N) return -UK_DV_EINVAL;
    for (i = 0; i < 3; i++)
        if (offset[i] != offset[i] || offset[i] > 1e6f ||
            offset[i] < -1e6f)
            return -UK_DV_EINVAL; /* NaN/荒谬偏移大声拒绝 */
    memcpy(d->sensor_calib[id], offset, sizeof(d->sensor_calib[id]));
    d->sensor_calib_mask |= 1u << id;
    return 0;
}
int uk_dv_sensor_clear_calibration(uk_dv *d, uint32_t id) {
    if (!d || id >= UK_DV_SENSOR_N) return -UK_DV_EINVAL;
    d->sensor_calib_mask &= ~(1u << id); /* 真删偏移回原值 */
    memset(d->sensor_calib[id], 0, sizeof(d->sensor_calib[id]));
    return 0;
}
int uk_dv_device_info_get(uk_dv *d, int dev, uk_dv_device_info *out) {
    static const char *names[UK_DV_NDEV] = {
        "fingerprint", "identity", "mobile", "child", "mic",
        "location", "wifi", "audio_out", "camera", "sensor"
    };
    static const char *hals[UK_DV_NDEV] = {
        "android.hardware.biometrics.fingerprint/default",
        "android.hardware.radio/default",
        "android.hardware.radio/default",
        "",
        "android.hardware.audio/default",
        "android.hardware.gnss/default",
        "android.hardware.wifi/default",
        "android.hardware.audio/default",
        "android.hardware.camera.provider/default",
        "android.hardware.sensors/default"
    };
    if (!d || !out || dev < 0 || dev >= UK_DV_NDEV) return -UK_DV_EINVAL;
    out->name = names[dev]; out->hal_service = hals[dev];
    out->mode = d->mode[dev];
    out->effective = uk_dv_effective(d, dev);
    out->perm_id = uk_dv_perm_for(dev);
    return 0;
}

/* ---- phase20 guest property 面 ---- */
static int uk_dv_prop_emit(uk_dv_prop_cb cb, void *user, int *n,
                           const char *name, const char *value) {
    int r = cb(user, name, value);
    if (r < 0) return r;
    (*n)++;
    return 0;
}
int uk_dv_property_list(uk_dv *d, uk_dv_prop_cb cb, void *user) {
    uk_dv_identity id; uk_dv_mobile m; uk_dv_wifi_ap ap;
    char buf[96]; int n = 0, r, is_real = 0;
    if (!d || !cb) return -UK_DV_EINVAL;
    uk_dv_identity_get(d, &id);
#define UK_DV_EMIT(name, value) do { \
        r = uk_dv_prop_emit(cb, user, &n, (name), (value)); \
        if (r < 0) return r; } while (0)
    UK_DV_EMIT("ro.serialno", id.serial);
    UK_DV_EMIT("ro.boot.serialno", id.serial);
    UK_DV_EMIT("ro.build.fingerprint", id.build_fingerprint);
    UK_DV_EMIT("ro.product.model", id.model);
    UK_DV_EMIT("ro.product.brand", id.brand);
    UK_DV_EMIT("ro.product.manufacturer", id.brand);
    UK_DV_EMIT("ro.ukernel.android_id", id.android_id);
    /* gsm.* 按生效档: REAL 无宿主/无权限时 mobile_get 确定性失败,
     * 此时 gsm 面如实空值 + mobile_real=1 明示, 不填虚拟冒充。 */
    r = uk_dv_mobile_get(d, &m, &is_real);
    if (r < 0) { memset(&m, 0, sizeof(m)); m.signal_dbm = -140;
                 is_real = (d->mode[UK_DV_MOBILE] == UK_DV_REAL); }
    UK_DV_EMIT("gsm.operator.alpha", m.carrier);
    UK_DV_EMIT("gsm.operator.numeric", m.mcc_mnc);
    UK_DV_EMIT("gsm.sim.operator.alpha", m.carrier);
    UK_DV_EMIT("gsm.sim.operator.numeric", m.mcc_mnc);
    UK_DV_EMIT("gsm.sim.state",
               m.sim_state == 1 ? "READY" :
               m.sim_state == 2 ? "PIN_REQUIRED" : "ABSENT");
    snprintf(buf, sizeof(buf), "%d", m.network_type);
    UK_DV_EMIT("gsm.network.type", buf);
    UK_DV_EMIT("gsm.roaming", m.roaming ? "true" : "false");
    snprintf(buf, sizeof(buf), "%d", is_real);
    UK_DV_EMIT("sys.ukernel.dv.mobile_real", buf);
    snprintf(buf, sizeof(buf), "%d", uk_dv_signal_level(m.signal_dbm));
    UK_DV_EMIT("sys.ukernel.dv.signal_level", buf);
    r = uk_dv_wifi_info(d, &ap, &is_real);
    UK_DV_EMIT("sys.ukernel.dv.wifi_ssid", r == 0 ? ap.ssid : "");
    snprintf(buf, sizeof(buf), "%d", r == 0 ? is_real : 0);
    UK_DV_EMIT("sys.ukernel.dv.wifi_real", buf);
    /* DEVICE-HAL phase1: 相机/传感器生效档同源明示 */
    r = uk_dv_camera_count(d, &is_real);
    snprintf(buf, sizeof(buf), "%d", r >= 0 ? is_real : 0);
    UK_DV_EMIT("sys.ukernel.dv.camera_real", buf);
    snprintf(buf, sizeof(buf), "%d", r >= 0 ? r : 0);
    UK_DV_EMIT("sys.ukernel.dv.camera_count", buf);
    r = uk_dv_sensor_count(d, &is_real);
    snprintf(buf, sizeof(buf), "%d", r >= 0 ? is_real : 0);
    UK_DV_EMIT("sys.ukernel.dv.sensor_real", buf);
    snprintf(buf, sizeof(buf), "%d", r >= 0 ? r : 0);
    UK_DV_EMIT("sys.ukernel.dv.sensor_count", buf);
    snprintf(buf, sizeof(buf), "0x%08x", uk_dv_advertised(d));
    UK_DV_EMIT("sys.ukernel.dv.advertised", buf);
    snprintf(buf, sizeof(buf), "%u", uk_dv_fp_enrolled(d));
    UK_DV_EMIT("sys.ukernel.dv.fp_enrolled", buf);
#undef UK_DV_EMIT
    return n;
}

/* ---- phase21 guest 设备 syscall 数据面 (1091 UK_DEV_CALL) ---- */
#include <stdio.h>
static void uk_dv_sanitize(char *s) {
    for (; *s; s++) if (*s == ' ' || *s == '\t' || *s == '\n') *s = '_';
}
int uk_dv_call_text(uk_dv *d, int op, uint32_t arg, char *buf, size_t cap) {
    uk_surface_decision("dv_device", "uk_dv_call_text", NULL);
    uk_channel_arbitrate(UK_CD_DEVICE,
    UK_CH_BIT(UK_CH_HOST_DIRECT) |
    UK_CH_BIT(UK_CH_VIRTUAL), "dv_call_text", NULL);
    char tmp[1024]; int r, is_real = 0, n;
    if (!d || !buf || cap == 0) return -UK_DV_EINVAL;
    switch (op) {
    case UK_DV_OP_CAPS:
        n = snprintf(tmp, sizeof(tmp),
            "advertised=0x%08x fp_enrolled=%u reset_count=%u "
            "real_device_verified=0 selinux=allow-only",
            uk_dv_advertised(d), uk_dv_fp_enrolled(d),
            uk_dv_reset_count(d));
        break;
    case UK_DV_OP_IDENTITY: {
        uk_dv_identity id; uk_dv_identity_get(d, &id);
        n = snprintf(tmp, sizeof(tmp),
            "imei=%s imei2=%s serial=%s android_id=%s model=%s "
            "brand=%s is_real=0 real_device_verified=0",
            id.imei, id.imei2, id.serial, id.android_id, id.model,
            id.brand);
        break; }
    case UK_DV_OP_MOBILE: {
        uk_dv_mobile m; r = uk_dv_mobile_get(d, &m, &is_real);
        if (r < 0) return r;
        uk_dv_sanitize(m.carrier);
        n = snprintf(tmp, sizeof(tmp),
            "carrier=%s mcc_mnc=%s sim_state=%d signal_dbm=%d "
            "signal_level=%d data_state=%d roaming=%d network_type=%d "
            "is_real=%d real_device_verified=0",
            m.carrier, m.mcc_mnc, m.sim_state, m.signal_dbm,
            uk_dv_signal_level(m.signal_dbm), m.data_state, m.roaming,
            m.network_type, is_real);
        break; }
    case UK_DV_OP_WIFI_INFO: {
        uk_dv_wifi_ap ap; r = uk_dv_wifi_info(d, &ap, &is_real);
        if (r < 0) return r;
        uk_dv_sanitize(ap.ssid);
        n = snprintf(tmp, sizeof(tmp),
            "ssid=%s bssid=%s rssi_dbm=%d freq_mhz=%u connected=%d "
            "ip4=%u.%u.%u.%u is_real=%d real_device_verified=0",
            ap.ssid, ap.bssid, ap.rssi_dbm, ap.freq_mhz, ap.connected,
            (ap.ip4 >> 24) & 255, (ap.ip4 >> 16) & 255,
            (ap.ip4 >> 8) & 255, ap.ip4 & 255, is_real);
        break; }
    case UK_DV_OP_WIFI_SCAN: {
        uk_dv_wifi_ap aps[8]; int cnt, i, off;
        cnt = uk_dv_wifi_scan(d, aps, 8, &is_real);
        if (cnt < 0) return cnt;
        off = snprintf(tmp, sizeof(tmp), "count=%d is_real=%d", cnt,
                       is_real);
        for (i = 0; i < cnt && off > 0 && (size_t)off < sizeof(tmp); i++) {
            uk_dv_sanitize(aps[i].ssid);
            off += snprintf(tmp + off, sizeof(tmp) - (size_t)off,
                            " ap%d=%s,%d,%u", i, aps[i].ssid,
                            aps[i].rssi_dbm, aps[i].freq_mhz);
        }
        n = off;
        break; }
    case UK_DV_OP_LOCATION: {
        uk_dv_location loc; r = uk_dv_location_get(d, &loc, &is_real);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "lat=%.7f lon=%.7f accuracy_m=%.1f time_ms=%lld provider=%d "
            "is_real=%d real_device_verified=0",
            loc.lat, loc.lon, (double)loc.accuracy_m,
            (long long)loc.time_ms, loc.provider, is_real);
        break; }
    case UK_DV_OP_MIC: {
        static int16_t pcm[4800];
        uint32_t frames = arg ? arg : 480, i; int64_t sum = 0;
        if (frames > 4800) return -UK_DV_EINVAL;
        r = uk_dv_mic_read(d, pcm, frames, 48000, 1, &is_real);
        if (r < 0) return r;
        for (i = 0; i < (uint32_t)r; i++) sum += pcm[i];
        n = snprintf(tmp, sizeof(tmp),
            "frames=%d rate=48000 channels=1 checksum=%lld is_real=%d "
            "real_device_verified=0", r, (long long)sum, is_real);
        break; }
    case UK_DV_OP_AUDIO: {
        static int16_t pcm[4800];
        uint32_t frames = arg ? arg : 480, i;
        if (frames > 4800) return -UK_DV_EINVAL;
        for (i = 0; i < frames; i++)
            pcm[i] = (int16_t)((i % 48) * 100 - 2400);
        r = uk_dv_audio_write(d, pcm, frames, 48000, 1, &is_real);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "frames=%d rate=48000 channels=1 is_real=%d "
            "real_device_verified=0", r, is_real);
        break; }
    case UK_DV_OP_FP_ENROLL:
        r = uk_dv_fp_enroll(d, arg);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp), "fp_enrolled=%u is_real=%d "
                     "real_device_verified=0", uk_dv_fp_enrolled(d),
                     uk_dv_effective(d, UK_DV_FINGERPRINT) == 1);
        break;
    case UK_DV_OP_FP_AUTH: {
        uint64_t tok = 0;
        r = uk_dv_fp_authenticate(d, arg, &tok);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "fp_result=%d token=0x%llx is_real=%d "
            "real_device_verified=0", r, (unsigned long long)tok,
            uk_dv_effective(d, UK_DV_FINGERPRINT) == 1);
        break; }
    case UK_DV_OP_SET_MODE: /* 控制面: guest 分派 ctl 门控后才到此 */
        r = uk_dv_set_mode(d, (int)(arg >> 8), (int)(arg & 255));
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp), "dev=%u mode=%u effective=%d "
                     "real_device_verified=0", arg >> 8, arg & 255,
                     uk_dv_effective(d, (int)(arg >> 8)));
        break;
    case UK_DV_OP_FACTORY_RESET: /* 控制面同上 */
        r = uk_dv_factory_reset(d);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp), "reset_count=%u is_real=0 "
                     "real_device_verified=0", uk_dv_reset_count(d));
        break;
    case UK_DV_OP_CAMERA: { /* DEVICE-HAL phase1 arg=cam_id, 64x48 摘要 */
        static uint8_t rgb[64 * 48 * 3]; uint32_t i, sum = 0;
        r = uk_dv_camera_capture(d, arg, 64, 48, rgb, sizeof(rgb), &is_real);
        if (r < 0) return r;
        for (i = 0; i < (uint32_t)r; i++) sum = sum * 31u + rgb[i];
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u width=64 height=48 format=RGB888 bytes=%d "
            "checksum=%u is_real=%d real_device_verified=0",
            arg, r, sum, is_real);
        break; }
    case UK_DV_OP_SENSOR: { /* DEVICE-HAL phase1 arg=sensor_id */
        float xyz[3]; int64_t t = 0;
        r = uk_dv_sensor_read(d, arg, xyz, &t, &is_real);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "sensor_id=%u x=%.5f y=%.5f z=%.5f time_ms=%lld "
            "is_real=%d real_device_verified=0",
            arg, (double)xyz[0], (double)xyz[1], (double)xyz[2],
            (long long)t, is_real);
        break; }
    case UK_DV_OP_CAMERA_SESSION: { /* DEVICE-HAL phase2 arg=cam_id */
        uk_dv_camera_params cp;
        r = uk_dv_camera_get_params(d, arg, &cp);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u open=%d zoom_permille=%u focus_permille=%u "
            "exposure_permille=%d flash_mode=%u preview_frames=%llu "
            "is_real=%d real_device_verified=0",
            arg, cp.open, cp.zoom_permille, cp.focus_permille,
            cp.exposure_permille, cp.flash_mode,
            (unsigned long long)cp.preview_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_SENSOR_INFO: { /* DEVICE-HAL phase2 arg=sensor_id */
        uk_dv_sensor_info si;
        r = uk_dv_sensor_get_info(d, arg, &si);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "sensor_id=%u enabled=%d rate_hz=%u wakeup=%d "
            "calibrated=%d samples=%llu requested_rate_hz=%u "
            "negotiated=%d is_real=%d real_device_verified=0",
            arg, si.enabled, si.rate_hz, si.wakeup, si.calibrated,
            (unsigned long long)si.samples, si.requested_rate_hz,
            si.negotiated,
            uk_dv_effective(d, UK_DV_SENSOR) == 1);
        break; }
    case UK_DV_OP_AUDIO_FORMAT: { /* DEVICE-HAL phase3 arg=dev */
        uk_dv_audio_format af;
        r = uk_dv_audio_get_format(d, (int)arg, &af);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "dev=%u negotiated=%d rate=%u channels=%u is_real=%d "
            "real_device_verified=0",
            arg, af.negotiated, af.rate, af.channels,
            uk_dv_effective(d, (int)arg) == 1);
        break; }
    case UK_DV_OP_CAMERA_ENCODE: { /* DEVICE-HAL phase4 arg=cam_id */
        uk_dv_camera_encode_config ec; uk_dv_camera_stream_info si;
        r = uk_dv_camera_get_encode_config(d, arg, &ec);
        if (r < 0) return r;
        r = uk_dv_camera_get_stream_info(d, arg, &si);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u configured=%d format=%s quality=%u "
            "bitrate_kbps=%u fps=%u enc_frames=%llu enc_bytes=%llu "
            "stream_active=%d stream_width=%u stream_height=%u "
            "stream_fps=%u stream_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ec.configured,
            ec.configured && ec.format == UK_DV_CAMERA_ENC_H264 ?
                "h264" : "jpeg",
            ec.quality, ec.bitrate_kbps, ec.fps,
            (unsigned long long)ec.frames,
            (unsigned long long)ec.bytes,
            si.active, si.width, si.height, si.fps,
            (unsigned long long)si.frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF: { /* DEVICE-HAL phase5 arg=cam_id */
        uk_dv_camera_jpeg_metadata md; char dt[20]; int i;
        r = uk_dv_camera_get_jpeg_metadata(d, arg, &md);
        if (r < 0) return r;
        memcpy(dt, md.datetime, sizeof(dt));
        for (i = 0; dt[i]; i++) if (dt[i] == ' ') dt[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_set=%d orientation=%u "
            "thumbnail_width=%u thumbnail_height=%u datetime=%s "
            "exif_frames=%llu is_real=%d real_device_verified=0",
            arg, md.set, md.orientation,
            md.thumbnail_width, md.thumbnail_height,
            dt[0] ? dt : "none",
            (unsigned long long)md.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT: { /* DEVICE-HAL phase6 */
        uk_dv_camera_exif_ext ex; char mk[32], mo[32], sw[32]; int i;
        r = uk_dv_camera_get_exif_ext(d, arg, &ex);
        if (r < 0) return r;
        memcpy(mk, ex.make, 32); memcpy(mo, ex.model, 32);
        memcpy(sw, ex.software, 32);
        for (i = 0; mk[i]; i++) if (mk[i] == ' ') mk[i] = '_';
        for (i = 0; mo[i]; i++) if (mo[i] == ' ') mo[i] = '_';
        for (i = 0; sw[i]; i++) if (sw[i] == ' ') sw[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext_set=%d make=%s model=%s software=%s "
            "exposure=%u/%u fnumber=%u/%u focal=%u/%u iso=%u "
            "flash=%d has_gps=%d gps_lat_e6=%d gps_lon_e6=%d "
            "gps_alt_mm=%d exif_ext_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, mk[0] ? mk : "none", mo[0] ? mo : "none",
            sw[0] ? sw : "none",
            ex.exposure_num, ex.exposure_den,
            ex.fnumber_num, ex.fnumber_den,
            ex.focal_num, ex.focal_den, ex.iso, ex.flash,
            ex.has_gps, ex.gps_lat_e6, ex.gps_lon_e6, ex.gps_alt_mm,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT2: { /* DEVICE-HAL phase7 */
        uk_dv_camera_exif_ext2 ex; char dt[20]; int i;
        r = uk_dv_camera_get_exif_ext2(d, arg, &ex);
        if (r < 0) return r;
        memcpy(dt, ex.datetime_original, sizeof(dt));
        for (i = 0; dt[i]; i++) if (dt[i] == ' ') dt[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext2_set=%d datetime_original=%s "
            "offset_time_original=%s metering_mode=%d "
            "white_balance=%d has_gps_time=%d gps_time=%u:%u:%u/%u "
            "gps_date=%s gps_speed=%c:%u/%u gps_direction=%c:%u "
            "exif_ext2_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, dt[0] ? dt : "none",
            ex.offset_time_original[0] ?
                ex.offset_time_original : "none",
            ex.metering_mode, ex.white_balance, ex.has_gps_time,
            ex.gps_hour, ex.gps_minute,
            ex.gps_second_num, ex.gps_second_den,
            ex.gps_date[0] ? ex.gps_date : "none",
            ex.gps_speed_ref ? ex.gps_speed_ref : '-',
            ex.gps_speed_num, ex.gps_speed_den,
            ex.gps_direction_ref ? ex.gps_direction_ref : '-',
            ex.gps_direction_deg_x100,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT3: { /* DEVICE-HAL phase8 */
        uk_dv_camera_exif_ext3 ex;
        r = uk_dv_camera_get_exif_ext3(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext3_set=%d exposure_program=%d "
            "sensing_method=%d scene_capture_type=%d "
            "gps_track=%c:%u has_gps_dest=%d "
            "gps_dest_lat_e6=%d gps_dest_lon_e6=%d "
            "gps_dest_bearing=%c:%u gps_dest_distance=%c:%u/%u "
            "exif_ext3_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.exposure_program, ex.sensing_method,
            ex.scene_capture_type,
            ex.gps_track_ref ? ex.gps_track_ref : '-',
            ex.gps_track_deg_x100, ex.has_gps_dest,
            ex.gps_dest_lat_e6, ex.gps_dest_lon_e6,
            ex.gps_dest_bearing_ref ? ex.gps_dest_bearing_ref : '-',
            ex.gps_dest_bearing_deg_x100,
            ex.gps_dest_distance_ref ?
                ex.gps_dest_distance_ref : '-',
            ex.gps_dest_distance_num, ex.gps_dest_distance_den,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT4: { /* DEVICE-HAL phase9 */
        uk_dv_camera_exif_ext4 ex;
        char datum[32], proc[32], area[32]; int i;
        r = uk_dv_camera_get_exif_ext4(d, arg, &ex);
        if (r < 0) return r;
        memcpy(datum, ex.gps_map_datum, 32);
        memcpy(proc, ex.gps_processing_method, 32);
        memcpy(area, ex.gps_area_information, 32);
        for (i = 0; datum[i]; i++)
            if (datum[i] == ' ') datum[i] = '_';
        for (i = 0; proc[i]; i++)
            if (proc[i] == ' ') proc[i] = '_';
        for (i = 0; area[i]; i++)
            if (area[i] == ' ') area[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext4_set=%d light_source=%d "
            "custom_rendered=%d exposure_mode=%d "
            "digital_zoom=%u/%u focal_35mm=%u gain_control=%d "
            "contrast=%d saturation=%d sharpness=%d "
            "subject_distance_range=%d gps_map_datum=%s "
            "gps_processing_method=%s gps_area_information=%s "
            "gps_differential=%d gps_hpos_error=%u/%u "
            "exif_ext4_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.light_source, ex.custom_rendered,
            ex.exposure_mode, ex.digital_zoom_num,
            ex.digital_zoom_den, ex.focal_35mm, ex.gain_control,
            ex.contrast, ex.saturation, ex.sharpness,
            ex.subject_distance_range,
            datum[0] ? datum : "none", proc[0] ? proc : "none",
            area[0] ? area : "none", ex.gps_differential,
            ex.gps_hpos_error_num, ex.gps_hpos_error_den,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT5: { /* DEVICE-HAL phase10 */
        uk_dv_camera_exif_ext5 ex;
        char devset[32], owner[32], body[32];
        char lmake[32], lmodel[32], lserial[32];
        char *strs[6]; int i, k;
        r = uk_dv_camera_get_exif_ext5(d, arg, &ex);
        if (r < 0) return r;
        memcpy(devset, ex.device_setting, 32);
        memcpy(owner, ex.camera_owner, 32);
        memcpy(body, ex.body_serial, 32);
        memcpy(lmake, ex.lens_make, 32);
        memcpy(lmodel, ex.lens_model, 32);
        memcpy(lserial, ex.lens_serial, 32);
        strs[0] = devset; strs[1] = owner; strs[2] = body;
        strs[3] = lmake; strs[4] = lmodel; strs[5] = lserial;
        for (k = 0; k < 6; k++)
            for (i = 0; strs[k][i]; i++)
                if (strs[k][i] == ' ') strs[k][i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext5_set=%d exif_version=%s "
            "components=%d,%d,%d,%d flashpix_version=%s "
            "color_space=%d file_source=%d scene_type=%d "
            "device_setting=%s image_unique_id=%s "
            "camera_owner=%s body_serial=%s "
            "lens_spec=%u/%u,%u/%u,%u/%u,%u/%u "
            "lens_make=%s lens_model=%s lens_serial=%s "
            "exif_ext5_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set,
            ex.exif_version[0] ? ex.exif_version : "none",
            ex.components[0], ex.components[1],
            ex.components[2], ex.components[3],
            ex.flashpix_version[0] ? ex.flashpix_version : "none",
            ex.color_space, ex.file_source, ex.scene_type,
            devset[0] ? devset : "none",
            ex.image_unique_id[0] ? ex.image_unique_id : "none",
            owner[0] ? owner : "none",
            body[0] ? body : "none",
            ex.lens_spec_num[0], ex.lens_spec_den[0],
            ex.lens_spec_num[1], ex.lens_spec_den[1],
            ex.lens_spec_num[2], ex.lens_spec_den[2],
            ex.lens_spec_num[3], ex.lens_spec_den[3],
            lmake[0] ? lmake : "none",
            lmodel[0] ? lmodel : "none",
            lserial[0] ? lserial : "none",
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT6: { /* DEVICE-HAL phase11 */
        uk_dv_camera_exif_ext6 ex;
        r = uk_dv_camera_get_exif_ext6(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext6_set=%d sensitivity_type=%d "
            "standard_output_sensitivity=%u "
            "recommended_exposure_index=%u iso_speed=%u "
            "iso_speed_latitude_yyy=%u "
            "iso_speed_latitude_zzz=%u "
            "subject_distance=%u/%u "
            "subject_area_count=%u subject_area=%u,%u,%u,%u "
            "flash_energy=%u/%u "
            "focal_plane_x_resolution=%u/%u "
            "focal_plane_y_resolution=%u/%u "
            "focal_plane_resolution_unit=%d "
            "composite_image=%d "
            "exif_ext6_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.sensitivity_type,
            ex.standard_output_sensitivity,
            ex.recommended_exposure_index, ex.iso_speed,
            ex.iso_speed_latitude_yyy,
            ex.iso_speed_latitude_zzz,
            ex.subject_distance_num, ex.subject_distance_den,
            ex.subject_area_count,
            ex.subject_area[0], ex.subject_area[1],
            ex.subject_area[2], ex.subject_area[3],
            ex.flash_energy_num, ex.flash_energy_den,
            ex.focal_plane_x_num, ex.focal_plane_x_den,
            ex.focal_plane_y_num, ex.focal_plane_y_den,
            ex.focal_plane_resolution_unit,
            ex.composite_image,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT7: { /* DEVICE-HAL phase12 */
        uk_dv_camera_exif_ext7 ex; char dt[20]; int i;
        r = uk_dv_camera_get_exif_ext7(d, arg, &ex);
        if (r < 0) return r;
        memcpy(dt, ex.datetime_digitized, sizeof(dt));
        for (i = 0; dt[i]; i++) if (dt[i] == ' ') dt[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext7_set=%d datetime_digitized=%s "
            "offset_time_digitized=%s subsec_time=%s "
            "subsec_time_original=%s subsec_time_digitized=%s "
            "shutter_speed=%d/%d aperture=%d/%d "
            "brightness=%d/%d exposure_bias=%d/%d "
            "max_aperture=%d/%d "
            "exif_ext7_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, dt[0] ? dt : "none",
            ex.offset_time_digitized[0] ?
                ex.offset_time_digitized : "none",
            ex.subsec_time[0] ? ex.subsec_time : "none",
            ex.subsec_time_original[0] ?
                ex.subsec_time_original : "none",
            ex.subsec_time_digitized[0] ?
                ex.subsec_time_digitized : "none",
            ex.shutter_speed_num, ex.shutter_speed_den,
            ex.aperture_num, ex.aperture_den,
            ex.brightness_num, ex.brightness_den,
            ex.exposure_bias_num, ex.exposure_bias_den,
            ex.max_aperture_num, ex.max_aperture_den,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT8: { /* DEVICE-HAL phase13 */
        uk_dv_camera_exif_ext8 ex; char uc[64], hex[129];
        static const char hd[] = "0123456789abcdef";
        uint32_t i;
        r = uk_dv_camera_get_exif_ext8(d, arg, &ex);
        if (r < 0) return r;
        memcpy(uc, ex.user_comment, sizeof(uc));
        for (i = 0; uc[i]; i++) if (uc[i] == ' ') uc[i] = '_';
        for (i = 0; i < ex.maker_note_len; i++) {
            hex[i * 2] = hd[ex.maker_note[i] >> 4];
            hex[i * 2 + 1] = hd[ex.maker_note[i] & 15];
        }
        hex[ex.maker_note_len * 2] = 0;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext8_set=%d offset_time=%s "
            "maker_note_len=%u maker_note_hex=%s "
            "user_comment=%s related_sound_file=%s "
            "source_image_number=%u,%u gamma=%u/%u "
            "exif_ext8_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set,
            ex.offset_time[0] ? ex.offset_time : "none",
            ex.maker_note_len, hex[0] ? hex : "none",
            uc[0] ? uc : "none",
            ex.related_sound_file[0] ?
                ex.related_sound_file : "none",
            ex.source_image_number[0], ex.source_image_number[1],
            ex.gamma_num, ex.gamma_den,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT9: { /* DEVICE-HAL phase14 */
        uk_dv_camera_exif_ext9 ex; char ar[32], cp[64];
        uint32_t i;
        r = uk_dv_camera_get_exif_ext9(d, arg, &ex);
        if (r < 0) return r;
        memcpy(ar, ex.artist, sizeof(ar));
        for (i = 0; ar[i]; i++) if (ar[i] == ' ') ar[i] = '_';
        memcpy(cp, ex.copyright, sizeof(cp));
        for (i = 0; cp[i]; i++) if (cp[i] == ' ') cp[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext9_set=%d "
            "x_resolution=%u/%u y_resolution=%u/%u "
            "resolution_unit=%d artist=%s "
            "white_point=%u/%u,%u/%u "
            "primary_chromaticities=%u/%u,%u/%u,%u/%u,%u/%u,%u/%u,%u/%u "
            "ycbcr_coefficients=%u/%u,%u/%u,%u/%u "
            "ycbcr_positioning=%d "
            "reference_black_white=%u/%u,%u/%u,%u/%u,%u/%u,%u/%u,%u/%u "
            "copyright=%s exif_ext9_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set,
            ex.x_resolution_num, ex.x_resolution_den,
            ex.y_resolution_num, ex.y_resolution_den,
            ex.resolution_unit, ar[0] ? ar : "none",
            ex.white_point_num[0], ex.white_point_den[0],
            ex.white_point_num[1], ex.white_point_den[1],
            ex.primary_chromaticities_num[0],
            ex.primary_chromaticities_den[0],
            ex.primary_chromaticities_num[1],
            ex.primary_chromaticities_den[1],
            ex.primary_chromaticities_num[2],
            ex.primary_chromaticities_den[2],
            ex.primary_chromaticities_num[3],
            ex.primary_chromaticities_den[3],
            ex.primary_chromaticities_num[4],
            ex.primary_chromaticities_den[4],
            ex.primary_chromaticities_num[5],
            ex.primary_chromaticities_den[5],
            ex.ycbcr_coefficients_num[0],
            ex.ycbcr_coefficients_den[0],
            ex.ycbcr_coefficients_num[1],
            ex.ycbcr_coefficients_den[1],
            ex.ycbcr_coefficients_num[2],
            ex.ycbcr_coefficients_den[2],
            ex.ycbcr_positioning,
            ex.reference_black_white_num[0],
            ex.reference_black_white_den[0],
            ex.reference_black_white_num[1],
            ex.reference_black_white_den[1],
            ex.reference_black_white_num[2],
            ex.reference_black_white_den[2],
            ex.reference_black_white_num[3],
            ex.reference_black_white_den[3],
            ex.reference_black_white_num[4],
            ex.reference_black_white_den[4],
            ex.reference_black_white_num[5],
            ex.reference_black_white_den[5],
            cp[0] ? cp : "none",
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT10: { /* DEVICE-HAL phase15 */
        uk_dv_camera_exif_ext10 ex; char bits[32], hex[129];
        static const char hd[] = "0123456789abcdef";
        uint32_t i; int bo = 0;
        r = uk_dv_camera_get_exif_ext10(d, arg, &ex);
        if (r < 0) return r;
        bits[0] = 0;
        for (i = 0; i < ex.bits_per_sample_count; i++)
            bo += snprintf(bits + bo, sizeof(bits) - (size_t)bo,
                           "%s%u", i ? "," : "",
                           ex.bits_per_sample[i]);
        for (i = 0; i < ex.source_exposure_times_len; i++) {
            hex[i * 2] = hd[ex.source_exposure_times[i] >> 4];
            hex[i * 2 + 1] = hd[ex.source_exposure_times[i] & 15];
        }
        hex[ex.source_exposure_times_len * 2] = 0;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext10_set=%d "
            "image_width=%u image_length=%u "
            "bits_per_sample=%s compression=%d "
            "photometric_interpretation=%d "
            "samples_per_pixel=%d planar_configuration=%d "
            "ycbcr_subsampling=%u,%u "
            "source_exposure_times_len=%u "
            "source_exposure_times_hex=%s "
            "exif_ext10_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.image_width, ex.image_length,
            bits[0] ? bits : "none", ex.compression,
            ex.photometric_interpretation, ex.samples_per_pixel,
            ex.planar_configuration, ex.ycbcr_subsampling[0],
            ex.ycbcr_subsampling[1],
            ex.source_exposure_times_len, hex[0] ? hex : "none",
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT11: { /* DEVICE-HAL phase16 */
        uk_dv_camera_exif_ext11 ex; char ph[64], ed[64], hex[129];
        static const char hd[] = "0123456789abcdef";
        uint32_t i;
        r = uk_dv_camera_get_exif_ext11(d, arg, &ex);
        if (r < 0) return r;
        memcpy(ph, ex.copyright_photographer, sizeof(ph));
        memcpy(ed, ex.copyright_editor, sizeof(ed));
        for (i = 0; ph[i]; i++) if (ph[i] == ' ') ph[i] = '_';
        for (i = 0; ed[i]; i++) if (ed[i] == ' ') ed[i] = '_';
        for (i = 0; i < ex.user_comment_len; i++) {
            hex[i * 2] = hd[ex.user_comment_bytes[i] >> 4];
            hex[i * 2 + 1] = hd[ex.user_comment_bytes[i] & 15];
        }
        hex[ex.user_comment_len * 2] = 0;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext11_set=%d "
            "copyright_photographer=%s copyright_editor=%s "
            "user_comment_charset=%s user_comment_len=%u "
            "user_comment_hex=%s "
            "exif_ext11_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ph[0] ? ph : "none", ed[0] ? ed : "none",
            ex.user_comment_charset == UK_DV_EXIF_UC_UNICODE ?
                "unicode" :
            ex.user_comment_charset == UK_DV_EXIF_UC_JIS ?
                "jis" : "none",
            ex.user_comment_len, hex[0] ? hex : "none",
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT12: { /* DEVICE-HAL phase17 */
        uk_dv_camera_exif_ext12 ex;
        char doc[64], desc[64], host[32], spec[32], pat[192];
        uint32_t i, cells, po = 0;
        r = uk_dv_camera_get_exif_ext12(d, arg, &ex);
        if (r < 0) return r;
        memcpy(doc, ex.document_name, sizeof(doc));
        memcpy(desc, ex.image_description, sizeof(desc));
        memcpy(host, ex.host_computer, sizeof(host));
        memcpy(spec, ex.spectral_sensitivity, sizeof(spec));
        for (i = 0; doc[i]; i++) if (doc[i] == ' ') doc[i] = '_';
        for (i = 0; desc[i]; i++) if (desc[i] == ' ') desc[i] = '_';
        for (i = 0; host[i]; i++) if (host[i] == ' ') host[i] = '_';
        for (i = 0; spec[i]; i++) if (spec[i] == ' ') spec[i] = '_';
        cells = ex.cfa_repeat_x * ex.cfa_repeat_y;
        pat[0] = 0;
        for (i = 0; i < cells; i++)
            po += (uint32_t)snprintf(pat + po, sizeof(pat) - po,
                                     "%s%u", i ? "," : "",
                                     ex.cfa_pattern[i]);
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext12_set=%d "
            "document_name=%s image_description=%s "
            "host_computer=%s spectral_sensitivity=%s "
            "compressed_bits_per_pixel=%u/%u "
            "subject_location=%u,%u exposure_index=%u/%u "
            "cfa_repeat=%ux%u cfa_pattern=%s "
            "exif_ext12_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, doc[0] ? doc : "none",
            desc[0] ? desc : "none", host[0] ? host : "none",
            spec[0] ? spec : "none",
            ex.compressed_bits_num, ex.compressed_bits_den,
            ex.subject_location[0], ex.subject_location[1],
            ex.exposure_index_num, ex.exposure_index_den,
            ex.cfa_repeat_x, ex.cfa_repeat_y,
            pat[0] ? pat : "none",
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT13: { /* DEVICE-HAL phase18 */
        uk_dv_camera_exif_ext13 ex; char pg[64]; uint32_t i;
        r = uk_dv_camera_get_exif_ext13(d, arg, &ex);
        if (r < 0) return r;
        memcpy(pg, ex.page_name, sizeof(pg));
        for (i = 0; pg[i]; i++) if (pg[i] == ' ') pg[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext13_set=%d "
            "new_subfile_type=%d thresholding=%d fill_order=%d "
            "page_name=%s page_number=%u,%u "
            "halftone_hints=%u,%u cfa_repeat_dim=%u,%u "
            "battery_level=%u/%u intercolor_profile_len=%u "
            "oecf=%ux%u "
            "exif_ext13_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.new_subfile_type, ex.thresholding,
            ex.fill_order, pg[0] ? pg : "none",
            ex.page_number[0], ex.page_number[1],
            ex.halftone_hints[0], ex.halftone_hints[1],
            ex.cfa_repeat_dim[0], ex.cfa_repeat_dim[1],
            ex.battery_num, ex.battery_den,
            ex.intercolor_profile_len,
            ex.oecf_columns, ex.oecf_rows,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT14: { /* DEVICE-HAL phase19 */
        uk_dv_camera_exif_ext14 ex; char tp[32], names[80];
        uint32_t i, no = 0;
        r = uk_dv_camera_get_exif_ext14(d, arg, &ex);
        if (r < 0) return r;
        memcpy(tp, ex.target_printer, sizeof(tp));
        for (i = 0; tp[i]; i++) if (tp[i] == ' ') tp[i] = '_';
        names[0] = 0;
        for (i = 0; i < ex.sfr_columns; i++)
            no += (uint32_t)snprintf(names + no, sizeof(names) - no,
                                     "%s%s", i ? "," : "",
                                     ex.sfr_names[i]);
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext14_set=%d "
            "subfile_type=%d cell=%ux%u "
            "x_position=%u/%u y_position=%u/%u "
            "gray_response_unit=%d predictor=%d "
            "ink_set=%d number_of_inks=%d "
            "target_printer=%s sfr=%ux%u sfr_names=%s "
            "exif_ext14_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.subfile_type,
            ex.cell_width, ex.cell_length,
            ex.x_position_num, ex.x_position_den,
            ex.y_position_num, ex.y_position_den,
            ex.gray_response_unit, ex.predictor,
            ex.ink_set, ex.number_of_inks,
            tp[0] ? tp : "none",
            ex.sfr_columns, ex.sfr_rows,
            names[0] ? names : "none",
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT15: { /* DEVICE-HAL phase20 */
        uk_dv_camera_exif_ext15 ex; char sf[32]; uint32_t i, no = 0;
        r = uk_dv_camera_get_exif_ext15(d, arg, &ex);
        if (r < 0) return r;
        sf[0] = 0;
        for (i = 0; i < ex.sample_format_count; i++)
            no += (uint32_t)snprintf(sf + no, sizeof(sf) - no,
                                     "%s%u", i ? "," : "",
                                     ex.sample_format[i]);
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext15_set=%d "
            "gray_curve_count=%u transfer_count=%u "
            "colormap_entries=%u sample_format=%s "
            "transfer_range=%u,%u,%u,%u,%u,%u "
            "xml_packet_len=%u "
            "exif_ext15_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.gray_curve_count, ex.transfer_count,
            ex.colormap_entries, sf[0] ? sf : "none",
            ex.transfer_range[0], ex.transfer_range[1],
            ex.transfer_range[2], ex.transfer_range[3],
            ex.transfer_range[4], ex.transfer_range[5],
            ex.xml_packet_len,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT16: { /* DEVICE-HAL phase21 */
        uk_dv_camera_exif_ext16 ex;
        char mn[32], mx[32], xs[32], ink[64];
        uint32_t i, no;
        r = uk_dv_camera_get_exif_ext16(d, arg, &ex);
        if (r < 0) return r;
        mn[0] = mx[0] = xs[0] = 0; no = 0;
        for (i = 0; i < ex.min_count; i++)
            no += (uint32_t)snprintf(mn + no, sizeof(mn) - no,
                                     "%s%u", i ? "," : "",
                                     ex.min_sample[i]);
        no = 0;
        for (i = 0; i < ex.max_count; i++)
            no += (uint32_t)snprintf(mx + no, sizeof(mx) - no,
                                     "%s%u", i ? "," : "",
                                     ex.max_sample[i]);
        no = 0;
        for (i = 0; i < ex.extra_count; i++)
            no += (uint32_t)snprintf(xs + no, sizeof(xs) - no,
                                     "%s%u", i ? "," : "",
                                     ex.extra_samples[i]);
        memcpy(ink, ex.ink_names, sizeof(ink));
        for (i = 0; ink[i]; i++) if (ink[i] == ' ') ink[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext16_set=%d "
            "rows_per_strip=%u min_sample=%s max_sample=%s "
            "t4_options=%d t6_options=%d tile=%ux%u "
            "ink_names=%s dot_range=%u,%u extra_samples=%s "
            "exif_ext16_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.rows_per_strip,
            mn[0] ? mn : "none", mx[0] ? mx : "none",
            ex.t4_options, ex.t6_options,
            ex.tile_width, ex.tile_length,
            ink[0] ? ink : "none",
            ex.dot_range[0], ex.dot_range[1],
            xs[0] ? xs : "none",
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT17: { /* DEVICE-HAL phase22 */
        uk_dv_camera_exif_ext17 ex;
        char mn[96], mx[96], pr[32], pt[32], opi[64];
        uint32_t i, no;
        r = uk_dv_camera_get_exif_ext17(d, arg, &ex);
        if (r < 0) return r;
        mn[0] = mx[0] = pr[0] = pt[0] = 0; no = 0;
        for (i = 0; i < ex.smin_count; i++)
            no += (uint32_t)snprintf(mn + no, sizeof(mn) - no,
                                     "%s%.6g", i ? "," : "",
                                     ex.smin_sample[i]);
        no = 0;
        for (i = 0; i < ex.smax_count; i++)
            no += (uint32_t)snprintf(mx + no, sizeof(mx) - no,
                                     "%s%.6g", i ? "," : "",
                                     ex.smax_sample[i]);
        no = 0;
        for (i = 0; i < ex.predictor_count; i++)
            no += (uint32_t)snprintf(pr + no, sizeof(pr) - no,
                                     "%s%u", i ? "," : "",
                                     ex.lossless_predictors[i]);
        no = 0;
        for (i = 0; i < ex.point_transform_count; i++)
            no += (uint32_t)snprintf(pt + no, sizeof(pt) - no,
                                     "%s%u", i ? "," : "",
                                     ex.point_transforms[i]);
        memcpy(opi, ex.opi_proxy, sizeof(opi));
        for (i = 0; opi[i]; i++) if (opi[i] == ' ') opi[i] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext17_set=%d "
            "smin_sample=%s smax_sample=%s "
            "jpeg_proc=%d jpeg_restart_interval=%d "
            "lossless_predictors=%s point_transforms=%s "
            "indexed=%d opi_proxy=%s "
            "exif_ext17_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set,
            mn[0] ? mn : "none", mx[0] ? mx : "none",
            ex.jpeg_proc, ex.jpeg_restart_interval,
            pr[0] ? pr : "none", pt[0] ? pt : "none",
            ex.indexed, opi[0] ? opi : "none",
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT18: { /* DEVICE-HAL phase23 */
        uk_dv_camera_exif_ext18 ex;
        r = uk_dv_camera_get_exif_ext18(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext18_set=%d "
            "clip_path_len=%u x_clip_path_units=%u "
            "y_clip_path_units=%u "
            "exif_ext18_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.clip_path_len,
            ex.x_clip_path_units, ex.y_clip_path_units,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT19: { /* DEVICE-HAL phase24 */
        uk_dv_camera_exif_ext19 ex;
        char hist[128]; size_t hi;
        r = uk_dv_camera_get_exif_ext19(d, arg, &ex);
        if (r < 0) return r;
        memcpy(hist, ex.image_history, sizeof(hist));
        for (hi = 0; hist[hi]; hi++)
            if (hist[hi] == ' ') hist[hi] = '_';
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext19_set=%d "
            "image_number=%u security_classification=%c "
            "image_history=%s standard_id=%u.%u.%u.%u "
            "exif_ext19_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.image_number,
            ex.security_classification ?
                ex.security_classification : '-',
            hist[0] ? hist : "none",
            ex.standard_id[0], ex.standard_id[1],
            ex.standard_id[2], ex.standard_id[3],
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    default:
        return -UK_DV_EINVAL;
    }
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -UK_DV_EIO;
    if ((size_t)n + 1 > cap) return -UK_DV_ERANGE;
    memcpy(buf, tmp, (size_t)n + 1);
    return n;
}

/* phase22 二进制 PCM: 头 16B magic UKPCM1 + u32le frames + u8 is_real
 * + u8 channels=1 + u16le rate_div10 (4800=48k) + u32le checksum(s16和)。
 * mic: 写头+PCM 返回总字节; audio: 校验头后把 PCM 写入 sink/宿主,
 * 返回 frames。真档无宿主/无权限沿 -ENODEV/-EPERM 不冒充。 */
static void uk_dv_pcm_put32(uint8_t *p, uint32_t v){p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;}
static uint32_t uk_dv_pcm_get32(const uint8_t *p){return p[0]|(p[1]<<8)|(p[2]<<16)|((uint32_t)p[3]<<24);}
int uk_dv_mic_pcm(uk_dv *d, uint32_t frames, uint8_t *buf, size_t cap){
    static int16_t pcm[4800]; int r,is_real=0; uint32_t i; int32_t sum=0;
    if(!d||!buf) return -UK_DV_EINVAL;
    if(!frames) frames=480;
    if(frames>4800) return -UK_DV_EINVAL;
    if(cap < UK_DV_PCM_HDR + (size_t)frames*2) return -UK_DV_ERANGE;
    r=uk_dv_mic_read(d,pcm,frames,48000,1,&is_real);
    if(r<0) return r;
    memset(buf,0,UK_DV_PCM_HDR); memcpy(buf,"UKPCM1",6);
    uk_dv_pcm_put32(buf+8,(uint32_t)r);
    buf[12]=(uint8_t)is_real; buf[13]=1; buf[14]=4800&255; buf[15]=4800>>8;
    for(i=0;i<(uint32_t)r;i++){ sum+=pcm[i];
        buf[UK_DV_PCM_HDR+i*2]=(uint8_t)pcm[i];
        buf[UK_DV_PCM_HDR+i*2+1]=(uint8_t)((uint16_t)pcm[i]>>8); }
    /* checksum 借头内 magic 后 2B? 不: 尾随校验放 PCM 后需 cap+4, 改为
     * 头 bytes6-7 存 checksum 低16, 全和由 guest 自算 PCM 复核。 */
    buf[6]=(uint8_t)sum; buf[7]=(uint8_t)((uint32_t)sum>>8);
    return UK_DV_PCM_HDR + r*2;
}
int uk_dv_audio_pcm(uk_dv *d, const uint8_t *buf, size_t len, uint32_t frames){
    static int16_t pcm[4800]; int is_real=0; uint32_t i,hf;
    if(!d||!buf) return -UK_DV_EINVAL;
    if(len < UK_DV_PCM_HDR || memcmp(buf,"UKPCM1",6)) return -UK_DV_EINVAL;
    hf=uk_dv_pcm_get32(buf+8);
    if(!frames) frames=hf;
    if(frames!=hf || frames>4800 || buf[13]!=1) return -UK_DV_EINVAL;
    if(len < UK_DV_PCM_HDR + (size_t)frames*2) return -UK_DV_ERANGE;
    for(i=0;i<frames;i++)
        pcm[i]=(int16_t)(buf[UK_DV_PCM_HDR+i*2]|(buf[UK_DV_PCM_HDR+i*2+1]<<8));
    return uk_dv_audio_write(d,pcm,frames,48000,1,&is_real);
}
