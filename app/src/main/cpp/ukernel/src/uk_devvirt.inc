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
    uint8_t camera_exif_maker_note[96]; /* DEVICE-HAL phase65 扩容 */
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
    uint8_t camera_exif_intercolor_profile[512]; /* DEVICE-HAL phase37 */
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
    /* DEVICE-HAL phase25 EXIF 传真/CFA/时区/噪声余标签面 (独立面) */
    int camera_exif_ext20_set;
    int32_t camera_exif_bad_fax_lines, camera_exif_clean_fax_data;
    int32_t camera_exif_consecutive_bad_fax_lines;
    uint8_t camera_exif_cfa_plane_color[4];
    uint32_t camera_exif_cfa_plane_count;
    int32_t camera_exif_interlace;
    int16_t camera_exif_timezone_offset[2];
    uint32_t camera_exif_timezone_count;
    int32_t camera_exif_self_timer_mode;
    uint8_t camera_exif_noise[64];
    uint32_t camera_exif_noise_len;
    uint64_t camera_exif_ext20_frames;
    /* DEVICE-HAL phase26 EXIF 计数联动严格面 (独立面) */
    int camera_exif_ext21_set;
    int camera_exif_strict_sample_counts;
    int camera_exif_strict_cfa_counts;
    int camera_exif_strict_frame_form;
    uint64_t camera_exif_ext21_frames;
    uint64_t camera_exif_ext21_rejected;
    /* DEVICE-HAL phase27 EXIF 光度/色彩联动严格面 (独立面) */
    int camera_exif_ext22_set;
    int camera_exif_strict_photometric_samples;
    int camera_exif_strict_bits_broadcast;
    int camera_exif_strict_color_space_tags;
    uint64_t camera_exif_ext22_frames;
    uint64_t camera_exif_ext22_rejected;
    /* DEVICE-HAL phase28 EXIF 调色板/平面/位深值域严格面 (独立面) */
    int camera_exif_ext23_set;
    int camera_exif_strict_palette_colormap;
    int camera_exif_strict_planar_layout;
    int camera_exif_strict_bits_value_domain;
    uint64_t camera_exif_ext23_frames;
    uint64_t camera_exif_ext23_rejected;
    /* DEVICE-HAL phase29 EXIF 复数/未定义/值域一致性严格面 */
    int camera_exif_ext24_set;
    int camera_exif_strict_complex_domain;
    int camera_exif_strict_undefined_format;
    int camera_exif_strict_domain_consistency;
    uint64_t camera_exif_ext24_frames;
    uint64_t camera_exif_ext24_rejected;
    /* DEVICE-HAL phase30 EXIF 响应曲线联动严格面 */
    int camera_exif_ext25_set;
    int camera_exif_strict_gray_response;
    int camera_exif_strict_transfer_function;
    int camera_exif_strict_undefined_curves;
    uint64_t camera_exif_ext25_frames;
    uint64_t camera_exif_ext25_rejected;
    /* DEVICE-HAL phase31 EXIF 响应曲线数值联动严格面 */
    int camera_exif_ext26_set;
    int camera_exif_strict_transfer_range_values;
    int camera_exif_strict_gray_curve_endpoints;
    int camera_exif_strict_transfer_endpoints;
    uint64_t camera_exif_ext26_frames;
    uint64_t camera_exif_ext26_rejected;
    /* DEVICE-HAL phase32 EXIF 逐通道/密度/码点严格面 */
    int camera_exif_ext27_set;
    int camera_exif_strict_per_channel_bits;
    int camera_exif_strict_gray_density_values;
    int camera_exif_strict_usercomment_codepoints;
    uint64_t camera_exif_ext27_frames;
    uint64_t camera_exif_ext27_rejected;
    /* DEVICE-HAL phase33 EXIF alpha/XMP/ICC 严格面 */
    int camera_exif_ext28_set;
    int camera_exif_strict_alpha_channel_bits;
    int camera_exif_strict_xmlpacket_semantics;
    int camera_exif_strict_icc_header_semantics;
    uint64_t camera_exif_ext28_frames;
    uint64_t camera_exif_ext28_rejected;
    /* DEVICE-HAL phase34 EXIF MakerNote/XMP属性/ICC头扩展严格面 */
    int camera_exif_ext29_set;
    int camera_exif_strict_makernote_structure;
    int camera_exif_strict_xmp_attributes;
    int camera_exif_strict_icc_header_extended;
    uint64_t camera_exif_ext29_frames;
    uint64_t camera_exif_ext29_rejected;
    /* DEVICE-HAL phase35 EXIF 合成曝光/XMP属性值/ICC日期严格面 */
    int camera_exif_ext30_set;
    int camera_exif_strict_source_exposure_times;
    int camera_exif_strict_xmp_attr_values;
    int camera_exif_strict_icc_datetime;
    uint64_t camera_exif_ext30_frames;
    uint64_t camera_exif_ext30_rejected;
    /* DEVICE-HAL phase36 EXIF XMP元素/MakerNote条目/几何严格面 */
    int camera_exif_ext31_set;
    int camera_exif_strict_xmp_element_content;
    int camera_exif_strict_makernote_entries;
    int camera_exif_strict_strip_tile_frame_geometry;
    uint64_t camera_exif_ext31_frames;
    uint64_t camera_exif_ext31_rejected;
    /* DEVICE-HAL phase37 EXIF XMP命名空间/ICC tag表/整除覆盖严格面 */
    int camera_exif_ext32_set;
    int camera_exif_strict_xmp_namespace_dupattr;
    int camera_exif_strict_icc_tag_table;
    int camera_exif_strict_strip_tile_exact_coverage;
    uint64_t camera_exif_ext32_frames;
    uint64_t camera_exif_ext32_rejected;
    /* DEVICE-HAL phase38 EXIF ICC语义/单通道/厂商头严格面 */
    int camera_exif_ext33_set;
    int camera_exif_strict_icc_tag_semantics;
    int camera_exif_strict_transfer_channel_match;
    int camera_exif_strict_makernote_vendor_header;
    uint64_t camera_exif_ext33_frames;
    uint64_t camera_exif_ext33_rejected;
    /* DEVICE-HAL phase39 EXIF 厂商条目/mluc记录/JPEG过程严格面 */
    int camera_exif_ext34_set;
    int camera_exif_strict_makernote_vendor_entries;
    int camera_exif_strict_icc_mluc_records;
    int camera_exif_strict_jpeg_proc_linkage;
    uint64_t camera_exif_ext34_frames;
    uint64_t camera_exif_ext34_rejected;
    /* DEVICE-HAL phase40 EXIF 条带/瓷砖/JPEG表数据偏移面 */
    int camera_exif_ext35_set;
    uint32_t camera_exif_strip_count;
    uint32_t camera_exif_strip_len[4];
    uint8_t camera_exif_strip_data[4][64];
    uint32_t camera_exif_tile_count;
    uint32_t camera_exif_tile_len[4];
    uint8_t camera_exif_tile_data[4][64];
    uint32_t camera_exif_jpeg_tables_len;
    uint8_t camera_exif_jpeg_tables[256];
    uint32_t camera_exif_jpeg_q_len;
    uint8_t camera_exif_jpeg_q_tables[128];
    uint32_t camera_exif_jpeg_dc_len;
    uint8_t camera_exif_jpeg_dc_tables[128];
    uint32_t camera_exif_jpeg_ac_len;
    uint8_t camera_exif_jpeg_ac_tables[128];
    uint64_t camera_exif_ext35_frames;
    /* DEVICE-HAL phase41 EXIF 条带/瓷砖几何与 JPEG 表严格面 */
    int camera_exif_ext36_set;
    int camera_exif_strict_strip_tile_data_geometry;
    int camera_exif_strict_jpeg_table_structure;
    int camera_exif_strict_jpeg_table_proc_linkage;
    uint64_t camera_exif_ext36_frames;
    uint64_t camera_exif_ext36_rejected;
    /* DEVICE-HAL phase42 EXIF JPEG表编码器对拍/字节总数严格面 */
    int camera_exif_ext37_set;
    int camera_exif_strict_jpeg_table_encoder_match;
    int camera_exif_strict_jpeg_table_presence_complete;
    int camera_exif_strict_strip_tile_byte_total_match;
    uint64_t camera_exif_ext37_frames;
    uint64_t camera_exif_ext37_rejected;
    /* DEVICE-HAL phase43 EXIF 内容/AC全表/Huffman对严格面 */
    int camera_exif_ext38_set;
    int camera_exif_strict_strip_tile_content_match;
    int camera_exif_strict_jpeg_ac_full_table_stream;
    int camera_exif_strict_jpeg_stream_huffman_pair_complete;
    uint64_t camera_exif_ext38_frames;
    uint64_t camera_exif_ext38_rejected;
    /* DEVICE-HAL phase44 EXIF 大数据扩容面 */
    int camera_exif_ext39_set;
    uint32_t camera_exif_big_strip_count;
    uint32_t camera_exif_big_strip_len[4];
    uint8_t camera_exif_big_strip_data[4][256];
    uint32_t camera_exif_big_tile_count;
    uint32_t camera_exif_big_tile_len[4];
    uint8_t camera_exif_big_tile_data[4][256];
    uint32_t camera_exif_big_jpeg_tables_len;
    uint8_t camera_exif_big_jpeg_tables[1024];
    uint32_t camera_exif_big_jpeg_q_len;
    uint8_t camera_exif_big_jpeg_q_tables[256];
    uint32_t camera_exif_big_jpeg_dc_len;
    uint8_t camera_exif_big_jpeg_dc_tables[256];
    uint32_t camera_exif_big_jpeg_ac_len;
    uint8_t camera_exif_big_jpeg_ac_tables[256];
    int camera_exif_strict_six_segment_stream_complete;
    int camera_exif_strict_ac_full_table_direct;
    int camera_exif_strict_large_content_match;
    uint64_t camera_exif_ext39_frames;
    uint64_t camera_exif_ext39_rejected;
    /* DEVICE-HAL phase45 EXIF X0212/瓷砖混合严格面 */
    int camera_exif_ext40_set;
    int camera_exif_strict_jis_x0212_present;
    int camera_exif_strict_ext39_tile_content_match;
    int camera_exif_strict_ext39_mixed_content_match;
    uint64_t camera_exif_ext40_frames;
    uint64_t camera_exif_ext40_rejected;
    /* DEVICE-HAL phase46 EXIF 半角片假名/共存/条带严格面 */
    int camera_exif_ext41_set;
    int camera_exif_strict_jis_halfwidth_katakana_present;
    int camera_exif_strict_jis_x0212_halfwidth_coexist;
    int camera_exif_strict_ext39_strip_content_match;
    uint64_t camera_exif_ext41_frames;
    uint64_t camera_exif_ext41_rejected;
    /* DEVICE-HAL phase47 EXIF 罗马字/X0212 已分配行严格面 */
    int camera_exif_ext42_set;
    int camera_exif_strict_jis_roman_present;
    int camera_exif_strict_jis_roman_yen_overline;
    int camera_exif_strict_jis_x0212_allocated_rows;
    uint64_t camera_exif_ext42_frames;
    uint64_t camera_exif_ext42_rejected;
    /* DEVICE-HAL phase48 EXIF 共存/X0212位级/ICC头尾严格面 */
    int camera_exif_ext43_set;
    int camera_exif_strict_jis_roman_halfwidth_coexist;
    int camera_exif_strict_jis_x0212_allocated_points;
    int camera_exif_strict_icc_header_tail;
    uint64_t camera_exif_ext43_frames;
    uint64_t camera_exif_ext43_rejected;
    /* DEVICE-HAL phase49 EXIF 私有语义/chad-A2B-B2A/四态严格面 */
    int camera_exif_ext44_set;
    int camera_exif_strict_makernote_private_semantics;
    int camera_exif_strict_icc_chad_a2b_b2a;
    int camera_exif_strict_jis_four_state_coexist;
    uint64_t camera_exif_ext44_frames;
    uint64_t camera_exif_ext44_rejected;
    /* DEVICE-HAL phase50 EXIF 复合/CLUT/顺序严格面 */
    int camera_exif_ext45_set;
    int camera_exif_strict_makernote_undefined_composite;
    int camera_exif_strict_icc_mab_clut_matrix;
    int camera_exif_strict_jis_four_state_order_repeat;
    uint64_t camera_exif_ext45_frames;
    uint64_t camera_exif_ext45_rejected;
    /* DEVICE-HAL phase51 EXIF 枚举/单调角点/段长严格面 */
    int camera_exif_ext46_set;
    int camera_exif_strict_makernote_composite_enum_ranges;
    int camera_exif_strict_icc_mab_curve_clut_corners;
    int camera_exif_strict_jis_segment_limits_ascii_mix;
    uint64_t camera_exif_ext46_frames;
    uint64_t camera_exif_ext46_rejected;
    /* DEVICE-HAL phase52 EXIF 命名/采样全边/混排严格面 */
    int camera_exif_ext47_set;
    int camera_exif_strict_makernote_canon_named_enum;
    int camera_exif_strict_icc_curve_samples_clut_edges;
    int camera_exif_strict_jis_ascii_roman_yen_overline_mix;
    uint64_t camera_exif_ext47_frames;
    uint64_t camera_exif_ext47_rejected;
    /* DEVICE-HAL phase53 EXIF ShotAF/复合内线/全域严格面 */
    int camera_exif_ext48_set;
    int camera_exif_strict_makernote_canon_shot_af_named_enum;
    int camera_exif_strict_icc_matrix_curve_clut_interior;
    int camera_exif_strict_jis_roman_full_byte_domain;
    uint64_t camera_exif_ext48_frames;
    uint64_t camera_exif_ext48_rejected;
    /* DEVICE-HAL phase54 EXIF 双复合/全链/覆盖严格面 */
    int camera_exif_ext49_set;
    int camera_exif_strict_makernote_canon_shot_af_coexist_named;
    int camera_exif_strict_icc_full_chain_composite;
    int camera_exif_strict_jis_roman_byte_coverage;
    uint64_t camera_exif_ext49_frames;
    uint64_t camera_exif_ext49_rejected;
    /* DEVICE-HAL phase55 EXIF SonyNikon/逐点/逐类严格面 */
    int camera_exif_ext50_set;
    int camera_exif_strict_makernote_sony_nikon_named_enum;
    int camera_exif_strict_icc_full_chain_pointwise;
    int camera_exif_strict_jis_roman_class_coverage;
    uint64_t camera_exif_ext50_frames;
    uint64_t camera_exif_ext50_rejected;
    /* DEVICE-HAL phase56 EXIF 其余厂商/异点/逐类四严格面 */
    int camera_exif_ext51_set;
    int camera_exif_strict_makernote_other_named_enum;
    int camera_exif_strict_icc_full_chain_channel_points;
    int camera_exif_strict_jis_roman_class_coverage4;
    uint64_t camera_exif_ext51_frames;
    uint64_t camera_exif_ext51_rejected;
    /* DEVICE-HAL phase57 EXIF 命名唯一/端点/半角类账严格面 */
    int camera_exif_ext52_set;
    int camera_exif_strict_makernote_other_named_unique;
    int camera_exif_strict_icc_full_chain_endpoint_points;
    int camera_exif_strict_jis_halfwidth_class_account;
    uint64_t camera_exif_ext52_frames;
    uint64_t camera_exif_ext52_rejected;
    /* DEVICE-HAL phase58 EXIF tag升序/四通道/半角类账二严格面 */
    int camera_exif_ext53_set;
    int camera_exif_strict_makernote_other_named_tag_order;
    int camera_exif_strict_icc_four_channel_points;
    int camera_exif_strict_jis_halfwidth_class_account2;
    uint64_t camera_exif_ext53_frames;
    uint64_t camera_exif_ext53_rejected;
    /* DEVICE-HAL phase59 EXIF 值序/四通道输出/半角类账三严格面 */
    int camera_exif_ext54_set;
    int camera_exif_strict_makernote_other_named_value_order;
    int camera_exif_strict_icc_four_channel_output_points;
    int camera_exif_strict_jis_halfwidth_class_account3;
    uint64_t camera_exif_ext54_frames;
    uint64_t camera_exif_ext54_rejected;
    /* DEVICE-HAL phase60 EXIF 值严格递增/四通道输入/半角端点严格面 */
    int camera_exif_ext55_set;
    int camera_exif_strict_makernote_other_named_value_strict_order;
    int camera_exif_strict_icc_four_channel_input_points;
    int camera_exif_strict_jis_halfwidth_range_endpoints;
    uint64_t camera_exif_ext55_frames;
    uint64_t camera_exif_ext55_rejected;
    /* DEVICE-HAL phase61 EXIF 值步长/四通道M/半角端点序严格面 */
    int camera_exif_ext56_set;
    int camera_exif_strict_makernote_other_named_value_step;
    int camera_exif_strict_icc_four_channel_m_points;
    int camera_exif_strict_jis_halfwidth_endpoint_order;
    uint64_t camera_exif_ext56_frames;
    uint64_t camera_exif_ext56_rejected;
    /* DEVICE-HAL phase62 EXIF 步长上界/四通道A/半角端点间距严格面 */
    int camera_exif_ext57_set;
    int camera_exif_strict_makernote_other_named_value_step_bound;
    int camera_exif_strict_icc_four_channel_a_points;
    int camera_exif_strict_jis_halfwidth_endpoint_span;
    uint64_t camera_exif_ext57_frames;
    uint64_t camera_exif_ext57_rejected;
    /* DEVICE-HAL phase63 EXIF 步长恰一/界宽联动/端点间距收紧严格面 */
    int camera_exif_ext58_set;
    int camera_exif_strict_makernote_other_named_value_step_exact;
    int camera_exif_strict_icc_four_channel_curve_width_linkage;
    int camera_exif_strict_jis_halfwidth_endpoint_span_tight;
    uint64_t camera_exif_ext58_frames;
    uint64_t camera_exif_ext58_rejected;
    /* DEVICE-HAL phase64 EXIF 步长恰一首值零/界宽联动收紧/间距再收紧严格面 */
    int camera_exif_ext59_set;
    int camera_exif_strict_makernote_other_named_value_step_exact_first_zero;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_eighth;
    int camera_exif_strict_jis_halfwidth_endpoint_span_tighter;
    uint64_t camera_exif_ext59_frames;
    uint64_t camera_exif_ext59_rejected;
    /* DEVICE-HAL phase65 EXIF 步长恰一首值零末值二三/界宽联动再收紧/间距再再收紧严格面 */
    int camera_exif_ext60_set;
    int camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_two_three;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_sixteenth;
    int camera_exif_strict_jis_halfwidth_endpoint_span_tightest;
    uint64_t camera_exif_ext60_frames;
    uint64_t camera_exif_ext60_rejected;
    /* DEVICE-HAL phase66 EXIF 步长恰一首值零末值恰三/界宽联动再再收紧/间距至多二严格面 */
    int camera_exif_ext61_set;
    int camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_three;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_second;
    int camera_exif_strict_jis_halfwidth_endpoint_span_at_most_two;
    uint64_t camera_exif_ext61_frames;
    uint64_t camera_exif_ext61_rejected;
    /* DEVICE-HAL phase67 EXIF Canon三复合/界宽联动再再再收紧/间距至多一严格面 */
    int camera_exif_ext62_set;
    int camera_exif_strict_makernote_canon_three_composite_coexist_named;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_fourth;
    int camera_exif_strict_jis_halfwidth_endpoint_span_at_most_one;
    uint64_t camera_exif_ext62_frames;
    uint64_t camera_exif_ext62_rejected;
    /* DEVICE-HAL phase68 EXIF Canon三复合字数恰七/界宽联动再再再再收紧/端点首对严格面 */
    int camera_exif_ext63_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_one_twenty_eighth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair;
    uint64_t camera_exif_ext63_frames;
    uint64_t camera_exif_ext63_rejected;
    /* DEVICE-HAL phase69 EXIF Canon三复合恰七字tag升序/界宽联动再再再再再收紧/端点首尾对严格面 */
    int camera_exif_ext64_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_three;
    uint64_t camera_exif_ext64_frames;
    uint64_t camera_exif_ext64_rejected;
    /* DEVICE-HAL phase70 EXIF Canon三复合恰七字两两Hamming至少三/界宽联动再再再再再再收紧/端点首对加大写三数字三严格面 */
    int camera_exif_ext65_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three;
    uint64_t camera_exif_ext65_frames;
    uint64_t camera_exif_ext65_rejected;
    /* DEVICE-HAL phase71 EXIF Canon三复合恰七字两两Hamming至少四/界宽联动再再再再再再再收紧/端点首对加标点三取舍严格面 */
    int camera_exif_ext66_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff;
    uint64_t camera_exif_ext66_frames;
    uint64_t camera_exif_ext66_rejected;
    /* DEVICE-HAL phase72 EXIF Canon三复合恰七字两两Hamming至少五/界宽联动再再再再再再再收紧/端点首对标点三标点恰三distinct恰八严格面 */
    int camera_exif_ext67_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight;
    uint64_t camera_exif_ext67_frames;
    uint64_t camera_exif_ext67_rejected;
    /* DEVICE-HAL phase73 EXIF Canon三复合恰七字两两Hamming至少六/界宽联动再再再再再再再再收紧/端点首对类分布恰账严格面 */
    int camera_exif_ext68_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two;
    uint64_t camera_exif_ext68_frames;
    uint64_t camera_exif_ext68_rejected;
    /* DEVICE-HAL phase74 EXIF Canon Hamming six word-sum distinct/linkage eight-thousand/JIS class tradeoff strict face */
    int camera_exif_ext69_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff;
    uint64_t camera_exif_ext69_frames;
    uint64_t camera_exif_ext69_rejected;
    /* DEVICE-HAL phase75 EXIF Canon weighted-sum distinct/linkage sixteen-thousand/JIS class-order strict face */
    int camera_exif_ext70_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper;
    uint64_t camera_exif_ext70_frames;
    uint64_t camera_exif_ext70_rejected;
    /* DEVICE-HAL phase76 EXIF Canon squared-sum distinct/linkage thirty-two-thousand/JIS class-last-order strict face */
    int camera_exif_ext71_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit;
    uint64_t camera_exif_ext71_frames;
    uint64_t camera_exif_ext71_rejected;
    /* DEVICE-HAL phase77 EXIF Canon cubed-sum distinct/linkage sixty-five-thousand/JIS class-runs strict face */
    int camera_exif_ext72_set;
    int camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct;
    int camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth;
    int camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four;
    uint64_t camera_exif_ext72_frames;
    uint64_t camera_exif_ext72_rejected;
    /* DEVICE-HAL phase78 EXIF Canon fourth-power distinct/linkage zero/JIS final-run strict face */
    int camera_exif_ext73_set;
    int camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct;
    int camera_strict_icc_four_channel_curve_width_linkage_zero;
    int camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two;
    uint64_t camera_exif_ext73_frames;
    uint64_t camera_exif_ext73_rejected;
    /* DEVICE-HAL phase79 EXIF Canon weighted-squared distinct/linkage zero curv-only/JIS first-run strict face */
    int camera_exif_ext74_set;
    int camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct;
    int camera_strict_icc_four_channel_curve_width_linkage_zero_curv_only;
    int camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three;
    uint64_t camera_exif_ext74_frames;
    uint64_t camera_exif_ext74_rejected;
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
/* DEVICE-HAL phase25: ext20 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext20_clear_state(uk_dv *d) {
    d->camera_exif_ext20_set = 0;
    d->camera_exif_bad_fax_lines = -1;
    d->camera_exif_clean_fax_data = -1;
    d->camera_exif_consecutive_bad_fax_lines = -1;
    memset(d->camera_exif_cfa_plane_color, 0,
           sizeof(d->camera_exif_cfa_plane_color));
    d->camera_exif_cfa_plane_count = 0;
    d->camera_exif_interlace = -1;
    memset(d->camera_exif_timezone_offset, 0,
           sizeof(d->camera_exif_timezone_offset));
    d->camera_exif_timezone_count = 0;
    d->camera_exif_self_timer_mode = -1;
    memset(d->camera_exif_noise, 0, sizeof(d->camera_exif_noise));
    d->camera_exif_noise_len = 0;
    d->camera_exif_ext20_frames = 0;
}
/* DEVICE-HAL phase26: ext21 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext21_clear_state(uk_dv *d) {
    d->camera_exif_ext21_set = 0;
    d->camera_exif_strict_sample_counts = 0;
    d->camera_exif_strict_cfa_counts = 0;
    d->camera_exif_strict_frame_form = 0;
    d->camera_exif_ext21_frames = 0;
    d->camera_exif_ext21_rejected = 0;
}
/* DEVICE-HAL phase26: 编码期跨面联动校验 (口径见头文件);
 * 返回 1 一致 / 0 违例。只读各面已设状态, 不改账。 */
static int uk_dv_exif_ext21_consistent(uk_dv *d, uint32_t w,
                                       uint32_t h) {
    if (d->camera_exif_strict_sample_counts) {
        uint32_t counts[8]; int nc = 0, i;
        uint32_t samples = d->camera_exif_ext10_set &&
            d->camera_exif_samples_per_pixel > 0 ?
            (uint32_t)d->camera_exif_samples_per_pixel : 0;
        uint32_t extra = d->camera_exif_ext16_set ?
            d->camera_exif_extra_count : 0;
        if (d->camera_exif_ext10_set && d->camera_exif_bits_count)
            counts[nc++] = d->camera_exif_bits_count;
        if (d->camera_exif_ext16_set && d->camera_exif_min_count)
            counts[nc++] = d->camera_exif_min_count;
        if (d->camera_exif_ext16_set && d->camera_exif_max_count)
            counts[nc++] = d->camera_exif_max_count;
        if (d->camera_exif_ext15_set &&
            d->camera_exif_sample_format_count)
            counts[nc++] = d->camera_exif_sample_format_count;
        if (d->camera_exif_ext17_set && d->camera_exif_smin_count)
            counts[nc++] = d->camera_exif_smin_count;
        if (d->camera_exif_ext17_set && d->camera_exif_smax_count)
            counts[nc++] = d->camera_exif_smax_count;
        if (d->camera_exif_ext17_set &&
            d->camera_exif_predictor_count)
            counts[nc++] = d->camera_exif_predictor_count;
        if (d->camera_exif_ext17_set &&
            d->camera_exif_point_transform_count)
            counts[nc++] = d->camera_exif_point_transform_count;
        for (i = 0; i < nc; i++) {
            if (samples && counts[i] != samples) return 0;
            if (!samples && counts[i] != counts[0]) return 0;
        }
        if (extra) {
            uint32_t base = samples ? samples :
                (nc ? counts[0] : 0);
            if (base && extra >= base) return 0;
        }
    }
    if (d->camera_exif_strict_cfa_counts) {
        int has_pattern = d->camera_exif_ext12_set &&
            d->camera_exif_cfa_repeat_x &&
            d->camera_exif_cfa_repeat_y;
        if (has_pattern && d->camera_exif_ext20_set &&
            d->camera_exif_cfa_plane_count) {
            uint32_t seen = 0, distinct = 0, i, n =
                d->camera_exif_cfa_repeat_x *
                d->camera_exif_cfa_repeat_y;
            for (i = 0; i < n; i++) {
                uint32_t bit = 1u << d->camera_exif_cfa_pattern[i];
                if (!(seen & bit)) { seen |= bit; distinct++; }
            }
            if (distinct != d->camera_exif_cfa_plane_count)
                return 0;
            for (i = 0; i < d->camera_exif_cfa_plane_count; i++)
                if (!(seen & (1u <<
                      d->camera_exif_cfa_plane_color[i])))
                    return 0;
        }
        if (has_pattern && d->camera_exif_ext13_set &&
            d->camera_exif_cfa_repeat_dim[0]) {
            uint32_t a = d->camera_exif_cfa_repeat_dim[0];
            uint32_t b = d->camera_exif_cfa_repeat_dim[1];
            uint32_t x = d->camera_exif_cfa_repeat_x;
            uint32_t y = d->camera_exif_cfa_repeat_y;
            if (!((a == x && b == y) || (a == y && b == x)))
                return 0;
        }
    }
    if (d->camera_exif_strict_frame_form) {
        if (d->camera_exif_ext10_set) {
            if (d->camera_exif_image_width &&
                d->camera_exif_image_width != w) return 0;
            if (d->camera_exif_image_length &&
                d->camera_exif_image_length != h) return 0;
            if (d->camera_exif_compression &&
                d->camera_exif_compression != 6) return 0;
        }
        if (d->camera_exif_ext17_set) {
            if (d->camera_exif_jpeg_proc >= 0 &&
                d->camera_exif_jpeg_proc != 1) return 0;
            if (d->camera_exif_jpeg_restart > 0) return 0;
        }
    }
    return 1;
}
/* DEVICE-HAL phase27: ext22 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext22_clear_state(uk_dv *d) {
    d->camera_exif_ext22_set = 0;
    d->camera_exif_strict_photometric_samples = 0;
    d->camera_exif_strict_bits_broadcast = 0;
    d->camera_exif_strict_color_space_tags = 0;
    d->camera_exif_ext22_frames = 0;
    d->camera_exif_ext22_rejected = 0;
}
/* DEVICE-HAL phase27: 光度分量数模型口径 (见头文件);
 * 返回 0 表示光度缺席/未知。 */
static uint32_t uk_dv_exif_photometric_components(int32_t photo) {
    switch (photo) {
    case 0: case 1: case 3: case 4: return 1;
    case 2: case 6: case 8: return 3;
    case 5: return 4;
    default: return 0;
    }
}
/* DEVICE-HAL phase27: 编码期跨面联动校验 (口径见头文件);
 * 返回 1 一致 / 0 违例。只读各面已设状态, 不改账。 */
static int uk_dv_exif_ext22_consistent(uk_dv *d) {
    int has_photo = d->camera_exif_ext10_set &&
        d->camera_exif_photometric >= 0;
    int32_t photo = has_photo ? d->camera_exif_photometric : -1;
    uint32_t components = has_photo ?
        uk_dv_exif_photometric_components(photo) : 0;
    uint32_t samples = d->camera_exif_ext10_set &&
        d->camera_exif_samples_per_pixel > 0 ?
        (uint32_t)d->camera_exif_samples_per_pixel : 0;
    uint32_t extra = d->camera_exif_ext16_set ?
        d->camera_exif_extra_count : 0;
    if (d->camera_exif_strict_photometric_samples) {
        if (extra && (!has_photo || !samples)) return 0;
        if (has_photo && samples) {
            if (samples < components) return 0;
            if (extra != samples - components) return 0;
        }
    }
    if (d->camera_exif_strict_bits_broadcast) {
        uint32_t bits = d->camera_exif_ext10_set ?
            d->camera_exif_bits_count : 0;
        uint32_t total = samples ? samples :
            (components ? components + extra : 0);
        if (bits && total && bits != 1 && bits != total)
            return 0;
    }
    if (d->camera_exif_strict_color_space_tags) {
        int ext9 = d->camera_exif_ext9_set;
        int has_sub = d->camera_exif_ext10_set &&
            d->camera_exif_ycbcr_subsampling[0];
        int has_coeff = ext9 &&
            d->camera_exif_ycbcr_coeff_den[0];
        int has_pos = ext9 && d->camera_exif_ycbcr_positioning;
        int has_chrom = ext9 &&
            d->camera_exif_chromaticities_den[0];
        int has_white = ext9 &&
            d->camera_exif_white_point_den[0];
        int has_refbw = ext9 && d->camera_exif_ref_bw_den[0];
        if ((has_sub || has_coeff || has_pos) && photo != 6)
            return 0;
        if (has_chrom && photo != 2) return 0;
        if (has_white && photo != 2 && photo != 6 && photo != 8)
            return 0;
        if (has_refbw && photo != 2 && photo != 6) return 0;
    }
    return 1;
}
/* DEVICE-HAL phase28: ext23 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext23_clear_state(uk_dv *d) {
    d->camera_exif_ext23_set = 0;
    d->camera_exif_strict_palette_colormap = 0;
    d->camera_exif_strict_planar_layout = 0;
    d->camera_exif_strict_bits_value_domain = 0;
    d->camera_exif_ext23_frames = 0;
    d->camera_exif_ext23_rejected = 0;
}
/* DEVICE-HAL phase28: 编码期跨面联动校验 (口径见头文件);
 * 返回 1 一致 / 0 违例。只读各面已设状态, 不改账。 */
static int uk_dv_exif_ext23_consistent(uk_dv *d) {
    int has_photo = d->camera_exif_ext10_set &&
        d->camera_exif_photometric >= 0;
    int32_t photo = has_photo ? d->camera_exif_photometric : -1;
    uint32_t samples = d->camera_exif_ext10_set &&
        d->camera_exif_samples_per_pixel > 0 ?
        (uint32_t)d->camera_exif_samples_per_pixel : 0;
    uint32_t entries = d->camera_exif_ext15_set ?
        d->camera_exif_colormap_entries : 0;
    uint32_t bits_count = d->camera_exif_ext10_set ?
        d->camera_exif_bits_count : 0;
    if (d->camera_exif_strict_palette_colormap) {
        if (entries && photo != 3) return 0;
        if (photo == 3 && !entries) return 0;
        if (entries && bits_count) {
            uint32_t bits = d->camera_exif_bits_per_sample[0];
            if (bits > 6 || entries != (1u << bits)) return 0;
        }
        if (d->camera_exif_ext17_set &&
            d->camera_exif_indexed >= 0 && photo != 3)
            return 0;
    }
    if (d->camera_exif_strict_planar_layout) {
        uint32_t extra = d->camera_exif_ext16_set ?
            d->camera_exif_extra_count : 0;
        uint32_t total = samples ? samples :
            (has_photo ?
             uk_dv_exif_photometric_components(photo) + extra : 0);
        if (d->camera_exif_ext10_set &&
            d->camera_exif_planar_configuration == 2) {
            if (photo == 3) return 0;
            if (total && total < 2) return 0;
            if (!total) return 0;
        }
        if (d->camera_exif_ext16_set &&
            d->camera_exif_rows_per_strip &&
            d->camera_exif_tile_width)
            return 0;
    }
    if (d->camera_exif_strict_bits_value_domain && bits_count) {
        uint32_t sf_count = d->camera_exif_ext15_set ?
            d->camera_exif_sample_format_count : 0;
        uint32_t mm_count = d->camera_exif_ext16_set ?
            d->camera_exif_max_count : 0;
        uint32_t s_count = d->camera_exif_ext17_set ?
            d->camera_exif_smax_count : 0;
        uint32_t n = bits_count, i;
        if (sf_count > n) n = sf_count;
        if (mm_count > n) n = mm_count;
        if (s_count > n) n = s_count;
        if (n > 4) n = 4;
        for (i = 0; i < n; i++) {
            uint32_t bits, fmt = 0;
            double umax;
            if (i < bits_count)
                bits = d->camera_exif_bits_per_sample[i];
            else if (bits_count == 1)
                bits = d->camera_exif_bits_per_sample[0];
            else continue;
            if (!bits || bits > 32) return 0;
            if (i < sf_count)
                fmt = d->camera_exif_sample_format[i];
            else if (sf_count == 1)
                fmt = d->camera_exif_sample_format[0];
            if (fmt == 3 && bits != 16 && bits != 32)
                return 0;
            if ((fmt == 5 || fmt == 6) && (bits & 1u))
                return 0;
            umax = (double)((1ULL << bits) - 1ULL);
            if (i < mm_count && bits < 16) {
                if (d->camera_exif_min_sample[i] > umax)
                    return 0;
                if (d->camera_exif_max_sample[i] > umax)
                    return 0;
            }
            if (i < s_count && fmt == 1) {
                if (d->camera_exif_smin_sample[i] < 0.0)
                    return 0;
                if (d->camera_exif_smax_sample[i] > umax)
                    return 0;
            }
            if (i < s_count && fmt == 2) {
                double half = (double)(1ULL << (bits - 1));
                if (d->camera_exif_smin_sample[i] < -half)
                    return 0;
                if (d->camera_exif_smax_sample[i] > half - 1.0)
                    return 0;
            }
        }
    }
    return 1;
}
/* DEVICE-HAL phase29: ext24 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext24_clear_state(uk_dv *d) {
    d->camera_exif_ext24_set = 0;
    d->camera_exif_strict_complex_domain = 0;
    d->camera_exif_strict_undefined_format = 0;
    d->camera_exif_strict_domain_consistency = 0;
    d->camera_exif_ext24_frames = 0;
    d->camera_exif_ext24_rejected = 0;
}
/* DEVICE-HAL phase29: 编码期跨面联动校验 (口径见头文件);
 * 返回 1 一致 / 0 违例。只读各面已设状态, 不改账。逐样本
 * 广播展开同 ext23: count=1 广播, 超出 count 的样本无声明。 */
static int uk_dv_exif_ext24_consistent(uk_dv *d) {
    uint32_t bits_count = d->camera_exif_ext10_set ?
        d->camera_exif_bits_count : 0;
    uint32_t sf_count = d->camera_exif_ext15_set ?
        d->camera_exif_sample_format_count : 0;
    uint32_t mm_count = d->camera_exif_ext16_set ?
        d->camera_exif_max_count : 0;
    uint32_t s_count = d->camera_exif_ext17_set ?
        d->camera_exif_smax_count : 0;
    uint32_t n = bits_count, i;
    if (sf_count > n) n = sf_count;
    if (mm_count > n) n = mm_count;
    if (s_count > n) n = s_count;
    if (n > 4) n = 4;
    if (d->camera_exif_strict_domain_consistency &&
        d->camera_exif_ext15_set &&
        d->camera_exif_colormap_entries && bits_count > 1) {
        for (i = 1; i < bits_count; i++)
            if (d->camera_exif_bits_per_sample[i] !=
                d->camera_exif_bits_per_sample[0])
                return 0; /* 异值 bits 色表无定义 */
    }
    if (d->camera_exif_strict_domain_consistency) {
        uint32_t mn = d->camera_exif_ext16_set ?
            d->camera_exif_min_count : 0;
        uint32_t sn = d->camera_exif_ext17_set ?
            d->camera_exif_smin_count : 0;
        if ((mn > 0) != (mm_count > 0)) return 0;
        if ((sn > 0) != (s_count > 0)) return 0;
    }
    for (i = 0; i < n; i++) {
        uint32_t bits = 0, fmt = 0;
        int has_bits = 0, has_mm, has_s;
        if (i < bits_count) {
            bits = d->camera_exif_bits_per_sample[i];
            has_bits = 1;
        } else if (bits_count == 1) {
            bits = d->camera_exif_bits_per_sample[0];
            has_bits = 1;
        }
        if (i < sf_count)
            fmt = d->camera_exif_sample_format[i];
        else if (sf_count == 1)
            fmt = d->camera_exif_sample_format[0];
        has_mm = i < mm_count || mm_count == 1;
        has_s = i < s_count || s_count == 1;
        if (d->camera_exif_strict_complex_domain && has_bits &&
            (fmt == 5 || fmt == 6)) {
            if (fmt == 6) {
                if (bits != 32) return 0; /* 双半精度分量 */
            } else {
                uint32_t c;
                double half;
                if ((bits & 1u) || bits < 4) return 0;
                c = bits / 2;
                half = (double)(1ULL << (c - 1));
                if (has_s) {
                    uint32_t si = i < s_count ? i : 0;
                    if (d->camera_exif_smin_sample[si] < -half)
                        return 0;
                    if (d->camera_exif_smax_sample[si] > half - 1.0)
                        return 0;
                }
            }
        }
        if (d->camera_exif_strict_undefined_format && fmt == 4 &&
            (has_mm || has_s))
            return 0; /* 未定义格式无值域声明 */
        (void)has_mm; (void)has_s;
    }
    return 1;
}
/* DEVICE-HAL phase30: ext25 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext25_clear_state(uk_dv *d) {
    d->camera_exif_ext25_set = 0;
    d->camera_exif_strict_gray_response = 0;
    d->camera_exif_strict_transfer_function = 0;
    d->camera_exif_strict_undefined_curves = 0;
    d->camera_exif_ext25_frames = 0;
    d->camera_exif_ext25_rejected = 0;
}
/* DEVICE-HAL phase30: 编码期跨面联动校验 (口径见头文件);
 * 返回 1 一致 / 0 违例。只读各面已设状态, 不改账。 */
static int uk_dv_exif_ext25_consistent(uk_dv *d) {
    int has_photo = d->camera_exif_ext10_set &&
        d->camera_exif_photometric >= 0;
    int32_t photo = has_photo ? d->camera_exif_photometric : -1;
    uint32_t samples = d->camera_exif_ext10_set &&
        d->camera_exif_samples_per_pixel > 0 ?
        (uint32_t)d->camera_exif_samples_per_pixel : 0;
    uint32_t gray_curve = d->camera_exif_ext15_set ?
        d->camera_exif_gray_curve_count : 0;
    int gray_unit = d->camera_exif_ext14_set &&
        d->camera_exif_gray_response_unit != 0;
    uint32_t transfer = d->camera_exif_ext15_set ?
        d->camera_exif_transfer_count : 0;
    int transfer_range = d->camera_exif_ext15_set &&
        (d->camera_exif_transfer_range[0] ||
         d->camera_exif_transfer_range[1] ||
         d->camera_exif_transfer_range[2] ||
         d->camera_exif_transfer_range[3] ||
         d->camera_exif_transfer_range[4] ||
         d->camera_exif_transfer_range[5]);
    if (d->camera_exif_strict_gray_response) {
        if (gray_curve && photo != 0 && photo != 1) return 0;
        if (gray_unit && !gray_curve) return 0;
        if (gray_curve && d->camera_exif_ext10_set &&
            d->camera_exif_bits_count) {
            uint32_t bits = d->camera_exif_bits_per_sample[0];
            if (bits > 4 || gray_curve != (1u << bits))
                return 0; /* 曲线条目须恰 2^bits */
        }
    }
    if (d->camera_exif_strict_transfer_function) {
        if (transfer) {
            if (!has_photo ||
                uk_dv_exif_photometric_components(photo) !=
                    transfer / 256)
                return 0; /* 通道数合光度 (phase38 单通道) */
            if (samples && samples < transfer / 256) return 0;
        }
        if (transfer_range && !transfer) return 0;
    }
    if (d->camera_exif_strict_undefined_curves &&
        (gray_curve || gray_unit || transfer ||
         transfer_range)) {
        uint32_t sf_count = d->camera_exif_ext15_set ?
            d->camera_exif_sample_format_count : 0;
        uint32_t i;
        for (i = 0; i < sf_count && i < 4; i++)
            if (d->camera_exif_sample_format[i] == 4)
                return 0; /* 未定义样本无响应曲线 */
    }
    return 1;
}
/* DEVICE-HAL phase31: ext26 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext26_clear_state(uk_dv *d) {
    d->camera_exif_ext26_set = 0;
    d->camera_exif_strict_transfer_range_values = 0;
    d->camera_exif_strict_gray_curve_endpoints = 0;
    d->camera_exif_strict_transfer_endpoints = 0;
    d->camera_exif_ext26_frames = 0;
    d->camera_exif_ext26_rejected = 0;
}
/* DEVICE-HAL phase31: 编码期跨面数值联动校验 (口径见头文件);
 * 返回 1 一致 / 0 违例。只读各面已设状态, 不改账。 */
static int uk_dv_exif_ext26_consistent(uk_dv *d) {
    uint32_t gray_curve = d->camera_exif_ext15_set ?
        d->camera_exif_gray_curve_count : 0;
    int gray_unit = d->camera_exif_ext14_set &&
        d->camera_exif_gray_response_unit != 0;
    uint32_t transfer = d->camera_exif_ext15_set ?
        d->camera_exif_transfer_count : 0;
    int transfer_range = d->camera_exif_ext15_set &&
        (d->camera_exif_transfer_range[0] ||
         d->camera_exif_transfer_range[1] ||
         d->camera_exif_transfer_range[2] ||
         d->camera_exif_transfer_range[3] ||
         d->camera_exif_transfer_range[4] ||
         d->camera_exif_transfer_range[5]);
    uint32_t bits = (d->camera_exif_ext10_set &&
        d->camera_exif_bits_count) ?
        d->camera_exif_bits_per_sample[0] : 0;
    uint32_t domain_max = !bits ? 255u :
        (bits >= 16 ? 65535u : ((1u << bits) - 1u));
    int ch;
    if (d->camera_exif_strict_transfer_range_values &&
        transfer_range) {
        if (!transfer) return 0; /* 范围无函数无所指 */
        if (bits)
            for (ch = 0; ch < 3; ch++)
                if (d->camera_exif_transfer_range[ch * 2 + 1] >
                    domain_max)
                    return 0; /* hi 超样本值域 */
    }
    if (d->camera_exif_strict_gray_curve_endpoints &&
        gray_curve) {
        uint32_t i;
        if (!gray_unit) return 0; /* 曲线数值无单位 */
        for (i = 1; i < gray_curve && i < 16; i++)
            if (d->camera_exif_gray_curve[i] <=
                d->camera_exif_gray_curve[i - 1])
                return 0; /* 平坦退化段 */
    }
    if (d->camera_exif_strict_transfer_endpoints && transfer) {
        for (ch = 0; ch < (int)(transfer / 256); ch++) {
            uint32_t first =
                d->camera_exif_transfer_function[ch * 256];
            uint32_t last =
                d->camera_exif_transfer_function[ch * 256 + 255];
            if (first >= last) return 0; /* 通道退化 */
            if (transfer_range) {
                uint32_t lo = (uint32_t)
                    d->camera_exif_transfer_range[ch * 2] *
                    65535u / domain_max;
                uint32_t hi = (uint32_t)
                    d->camera_exif_transfer_range[ch * 2 + 1] *
                    65535u / domain_max;
                if (first < lo || last > hi)
                    return 0; /* 端点出缩放 range */
            }
        }
    }
    return 1;
}
/* DEVICE-HAL phase32: ext27 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext27_clear_state(uk_dv *d) {
    d->camera_exif_ext27_set = 0;
    d->camera_exif_strict_per_channel_bits = 0;
    d->camera_exif_strict_gray_density_values = 0;
    d->camera_exif_strict_usercomment_codepoints = 0;
    d->camera_exif_ext27_frames = 0;
    d->camera_exif_ext27_rejected = 0;
}
/* DEVICE-HAL phase32: 编码期逐通道/密度/码点校验 (口径见
 * 头文件); 返回 1 一致 / 0 违例。只读各面已设状态。 */
static int uk_dv_exif_ext27_consistent(uk_dv *d) {
    uint32_t gray_curve = d->camera_exif_ext15_set ?
        d->camera_exif_gray_curve_count : 0;
    int32_t gray_unit = d->camera_exif_ext14_set ?
        d->camera_exif_gray_response_unit : 0;
    uint32_t transfer = d->camera_exif_ext15_set ?
        d->camera_exif_transfer_count : 0;
    int transfer_range = d->camera_exif_ext15_set &&
        (d->camera_exif_transfer_range[0] ||
         d->camera_exif_transfer_range[1] ||
         d->camera_exif_transfer_range[2] ||
         d->camera_exif_transfer_range[3] ||
         d->camera_exif_transfer_range[4] ||
         d->camera_exif_transfer_range[5]);
    int ch;
    if (d->camera_exif_strict_per_channel_bits &&
        (transfer || transfer_range) &&
        d->camera_exif_ext10_set &&
        d->camera_exif_bits_count > 1) {
        if (transfer &&
            d->camera_exif_bits_count < (int)(transfer / 256))
            return 0; /* 逐通道声明不全 */
        for (ch = 0; ch < (transfer ? (int)(transfer / 256)
                                     : 3); ch++) {
            uint32_t bits = d->camera_exif_bits_per_sample[ch];
            uint32_t domain_max = bits >= 16 ? 65535u :
                ((1u << bits) - 1u);
            if (transfer_range) {
                uint32_t lo = (uint32_t)
                    d->camera_exif_transfer_range[ch * 2] *
                    65535u / domain_max;
                uint32_t hi = (uint32_t)
                    d->camera_exif_transfer_range[ch * 2 + 1] *
                    65535u / domain_max;
                if (d->camera_exif_transfer_range[ch * 2 + 1] >
                    domain_max)
                    return 0; /* 该通道 hi 超其值域 */
                if (transfer &&
                    (d->camera_exif_transfer_function[ch * 256] <
                     lo ||
                     d->camera_exif_transfer_function
                         [ch * 256 + 255] > hi))
                    return 0; /* 端点出该通道缩放 range */
            }
        }
    }
    if (d->camera_exif_strict_gray_density_values &&
        gray_curve) {
        static const uint32_t scale[6] =
            {0, 10, 1000, 10000, 100000, 1000000};
        if (gray_unit < 1 || gray_unit > 5)
            return 0; /* 曲线密度无单位 */
        if (d->camera_exif_gray_curve[gray_curve - 1] >
            4u * scale[gray_unit])
            return 0; /* 末值密度超 4.0 */
    }
    if (d->camera_exif_strict_usercomment_codepoints &&
        d->camera_exif_ext11_set &&
        d->camera_exif_user_comment_charset ==
            UK_DV_EXIF_UC_UNICODE) {
        uint32_t i, len = d->camera_exif_user_comment_len;
        const uint8_t *b = d->camera_exif_user_comment_bytes;
        for (i = 0; i + 1 < len; i += 2) {
            uint32_t cp = ((uint32_t)b[i] << 8) | b[i + 1];
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                uint32_t v;
                if (i + 3 >= len) return 0;
                v = ((uint32_t)b[i + 2] << 8) | b[i + 3];
                if (v < 0xDC00 || v > 0xDFFF) return 0;
                cp = 0x10000u + ((cp - 0xD800u) << 10) +
                     (v - 0xDC00u);
                i += 2;
            }
            if ((cp >= 0xE000 && cp <= 0xF8FF) ||
                (cp >= 0xF0000 && cp <= 0xFFFFD) ||
                (cp >= 0x100000 && cp <= 0x10FFFD) ||
                (cp >= 0xFDD0 && cp <= 0xFDEF) ||
                (cp & 0xFFFEu) == 0xFFFEu || cp > 0x2FFFFu)
                return 0; /* 私用/非字符/未分配高平面 */
        }
    }
    return 1;
}
/* DEVICE-HAL phase33: ext28 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext28_clear_state(uk_dv *d) {
    d->camera_exif_ext28_set = 0;
    d->camera_exif_strict_alpha_channel_bits = 0;
    d->camera_exif_strict_xmlpacket_semantics = 0;
    d->camera_exif_strict_icc_header_semantics = 0;
    d->camera_exif_ext28_frames = 0;
    d->camera_exif_ext28_rejected = 0;
}
/* DEVICE-HAL phase33: 子串查找 (有界, 不依赖 NUL 终止) */
static int uk_dv_exif_find_sub(const uint8_t *b, uint32_t len,
                               const char *sub) {
    uint32_t i, sl = (uint32_t)strlen(sub);
    if (sl > len) return -1;
    for (i = 0; i + sl <= len; i++)
        if (!memcmp(b + i, sub, sl)) return (int)i;
    return -1;
}
/* DEVICE-HAL phase33: 编码期 alpha/XMP/ICC 校验 (口径见
 * 头文件); 返回 1 一致 / 0 违例。只读各面已设状态。 */
static int uk_dv_exif_ext28_consistent(uk_dv *d) {
    if (d->camera_exif_strict_alpha_channel_bits) {
        uint32_t extra = d->camera_exif_ext16_set ?
            d->camera_exif_extra_count : 0;
        uint32_t bits_count = d->camera_exif_ext10_set ?
            d->camera_exif_bits_count : 0;
        if (extra) {
            uint32_t abits, domain_max;
            if (bits_count != 4) return 0; /* alpha 位深未声明 */
            if (!d->camera_exif_ext10_set ||
                d->camera_exif_samples_per_pixel != 4)
                return 0; /* alpha 须四样本 */
            if (d->camera_exif_extra_samples[0] != 1 &&
                d->camera_exif_extra_samples[0] != 2)
                return 0; /* 未指明不算 alpha */
            abits = d->camera_exif_bits_per_sample[3];
            domain_max = abits >= 16 ? 65535u :
                ((1u << abits) - 1u);
            if (d->camera_exif_ext16_set &&
                d->camera_exif_max_count == 4 &&
                d->camera_exif_max_sample[3] > domain_max)
                return 0; /* alpha max 超其值域 */
        } else if (bits_count == 4) {
            return 0; /* 第四通道无 ExtraSamples 所指 */
        }
    }
    if (d->camera_exif_strict_xmlpacket_semantics &&
        d->camera_exif_ext15_set &&
        d->camera_exif_xml_packet_len) {
        const uint8_t *b = d->camera_exif_xml_packet;
        uint32_t len = d->camera_exif_xml_packet_len;
        int meta = uk_dv_exif_find_sub(b, len, "xmpmeta");
        int rdf = uk_dv_exif_find_sub(b, len, "rdf:RDF");
        int close_meta = uk_dv_exif_find_sub(b, len,
                                             "</x:xmpmeta>");
        int close_rdf = uk_dv_exif_find_sub(b, len, "</rdf:RDF>");
        if (meta < 0 || rdf < 0 || meta > rdf)
            return 0; /* 无 xmpmeta/RDF 或序反 */
        if (close_meta < 0 && close_rdf < 0)
            return 0; /* 无闭合 */
    }
    if (d->camera_exif_strict_icc_header_semantics &&
        d->camera_exif_ext13_set &&
        d->camera_exif_intercolor_profile_len) {
        const uint8_t *p = d->camera_exif_intercolor_profile;
        uint32_t len = d->camera_exif_intercolor_profile_len;
        static const char *spaces[] = {
            "RGB ", "GRAY", "CMYK", "Lab ", "XYZ " };
        int i, space_ok = 0;
        if (len < 40) return 0; /* 容纳签名域 */
        if (p[8] != 2 && p[8] != 4) return 0; /* 版本主号 */
        for (i = 0; i < 5; i++)
            if (!memcmp(p + 16, spaces[i], 4)) space_ok = 1;
        if (!space_ok) return 0; /* 数据色彩空间 */
        if (memcmp(p + 20, "XYZ ", 4) &&
            memcmp(p + 20, "Lab ", 4))
            return 0; /* PCS */
        if (memcmp(p + 36, "acsp", 4)) return 0; /* 签名 */
    }
    return 1;
}

/* DEVICE-HAL phase34: ext29 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext29_clear_state(uk_dv *d) {
    d->camera_exif_ext29_set = 0;
    d->camera_exif_strict_makernote_structure = 0;
    d->camera_exif_strict_xmp_attributes = 0;
    d->camera_exif_strict_icc_header_extended = 0;
    d->camera_exif_ext29_frames = 0;
    d->camera_exif_ext29_rejected = 0;
}
/* DEVICE-HAL phase34: 签名域全零或四位可打印 */
static int uk_dv_exif_sig_ok(const uint8_t *p) {
    int i, zero = 1;
    for (i = 0; i < 4; i++) if (p[i]) zero = 0;
    if (zero) return 1;
    for (i = 0; i < 4; i++)
        if (p[i] < 0x20 || p[i] > 0x7E) return 0;
    return 1;
}
/* DEVICE-HAL phase34: 编码期 MakerNote/XMP属性/ICC头扩展
 * 校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext29_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_structure &&
        d->camera_exif_ext8_set &&
        d->camera_exif_maker_note_len) {
        const uint8_t *b = d->camera_exif_maker_note;
        uint32_t len = d->camera_exif_maker_note_len, i;
        int le = len >= 4 && b[0] == 'I' && b[1] == 'I' &&
                 b[2] == 42 && b[3] == 0;
        int be = len >= 4 && b[0] == 'M' && b[1] == 'M' &&
                 b[2] == 0 && b[3] == 42;
        if (le || be) {
            uint32_t off, count, next;
            if (len < 8) return 0;
            off = le ? (uint32_t)b[4] | ((uint32_t)b[5] << 8) |
                       ((uint32_t)b[6] << 16) |
                       ((uint32_t)b[7] << 24)
                     : ((uint32_t)b[4] << 24) |
                       ((uint32_t)b[5] << 16) |
                       ((uint32_t)b[6] << 8) | b[7];
            if (off < 8 || off + 2 > len) return 0;
            count = le ? (uint32_t)b[off] |
                         ((uint32_t)b[off + 1] << 8)
                       : ((uint32_t)b[off] << 8) | b[off + 1];
            if (off + 2 + count * 12 + 4 > len) return 0;
            for (i = 0; i < count; i++) {
                const uint8_t *e = b + off + 2 + i * 12;
                uint32_t tag = le ? (uint32_t)e[0] |
                                    ((uint32_t)e[1] << 8)
                                  : ((uint32_t)e[0] << 8) | e[1];
                uint32_t type = le ? (uint32_t)e[2] |
                                     ((uint32_t)e[3] << 8)
                                   : ((uint32_t)e[2] << 8) | e[3];
                uint32_t cnt = le ? (uint32_t)e[4] |
                                    ((uint32_t)e[5] << 8) |
                                    ((uint32_t)e[6] << 16) |
                                    ((uint32_t)e[7] << 24)
                                  : ((uint32_t)e[4] << 24) |
                                    ((uint32_t)e[5] << 16) |
                                    ((uint32_t)e[6] << 8) | e[7];
                if (!tag || type < 1 || type > 12 || !cnt)
                    return 0;
            }
            { const uint8_t *e = b + off + 2 + count * 12;
              next = le ? (uint32_t)e[0] | ((uint32_t)e[1] << 8) |
                          ((uint32_t)e[2] << 16) |
                          ((uint32_t)e[3] << 24)
                        : ((uint32_t)e[0] << 24) |
                          ((uint32_t)e[1] << 16) |
                          ((uint32_t)e[2] << 8) | e[3]; }
            if (next && (next < 8 || next + 2 > len)) return 0;
        } else {
            uint32_t tok = 0;
            if (!((b[0] >= 'A' && b[0] <= 'Z') ||
                  (b[0] >= 'a' && b[0] <= 'z')))
                return 0; /* 无结构二进制 */
            while (tok < len && b[tok] &&
                   ((b[tok] >= 'A' && b[tok] <= 'Z') ||
                    (b[tok] >= 'a' && b[tok] <= 'z') ||
                    (b[tok] >= '0' && b[tok] <= '9') ||
                    b[tok] == ' ' || b[tok] == '_' ||
                    b[tok] == '-'))
                tok++;
            if (tok < 3 || tok >= len || b[tok] != 0 ||
                tok + 1 >= len)
                return 0; /* 厂商 token+NUL+载荷 */
        }
    }
    if (d->camera_exif_strict_xmp_attributes &&
        d->camera_exif_ext15_set &&
        d->camera_exif_xml_packet_len) {
        const uint8_t *b = d->camera_exif_xml_packet;
        uint32_t len = d->camera_exif_xml_packet_len, i;
        int quotes = 0;
        if (uk_dv_exif_find_sub(b, len, "xmlns:x=\"") < 0 ||
            uk_dv_exif_find_sub(b, len, "xmlns:rdf=\"") < 0 ||
            uk_dv_exif_find_sub(b, len, "rdf:Description") < 0)
            return 0; /* 命名空间声明/Description 缺席 */
        for (i = 0; i < len; i++) if (b[i] == '"') quotes++;
        if (!quotes || (quotes & 1)) return 0; /* 引号不配平 */
    }
    if (d->camera_exif_strict_icc_header_extended &&
        d->camera_exif_ext13_set &&
        d->camera_exif_intercolor_profile_len) {
        const uint8_t *p = d->camera_exif_intercolor_profile;
        uint32_t len = d->camera_exif_intercolor_profile_len;
        int i;
        if (len < 64) return 0; /* 容纳头扩展域 */
        if (!uk_dv_exif_sig_ok(p + 40)) return 0; /* 平台签名 */
        if (p[44] || p[45] || p[46] || (p[47] & ~3u))
            return 0; /* flags 保留位 */
        if (!uk_dv_exif_sig_ok(p + 48) ||
            !uk_dv_exif_sig_ok(p + 52))
            return 0; /* 制造商/型号签名 */
        for (i = 56; i < 63; i++) if (p[i]) return 0;
        if (p[63] & ~0xFu) return 0; /* attributes 保留位 */
    }
    return 1;
}
/* DEVICE-HAL phase35: ext30 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext30_clear_state(uk_dv *d) {
    d->camera_exif_ext30_set = 0;
    d->camera_exif_strict_source_exposure_times = 0;
    d->camera_exif_strict_xmp_attr_values = 0;
    d->camera_exif_strict_icc_datetime = 0;
    d->camera_exif_ext30_frames = 0;
    d->camera_exif_ext30_rejected = 0;
}
/* DEVICE-HAL phase35: 子串出现次数 (属性值重复声明判定) */
static int uk_dv_exif_count_sub(const uint8_t *b, uint32_t len,
                               const char *sub) {
    uint32_t sl = (uint32_t)strlen(sub), i; int n = 0;
    if (!sl || sl > len) return 0;
    for (i = 0; i + sl <= len; i++)
        if (!memcmp(b + i, sub, sl)) { n++; i += sl - 1; }
    return n;
}
/* DEVICE-HAL phase35: 编码期合成曝光/XMP属性值/ICC日期
 * 校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext30_consistent(uk_dv *d) {
    if (d->camera_exif_strict_source_exposure_times &&
        d->camera_exif_ext10_set &&
        d->camera_exif_source_exp_times_len) {
        const uint8_t *b = d->camera_exif_source_exp_times;
        uint32_t len = d->camera_exif_source_exp_times_len, i;
        if (len < 8 || (len & 7u)) return 0; /* 8B 有理项 */
        for (i = 0; i < len; i += 8) {
            uint32_t num = (uint32_t)b[i] |
                ((uint32_t)b[i + 1] << 8) |
                ((uint32_t)b[i + 2] << 16) |
                ((uint32_t)b[i + 3] << 24);
            uint32_t den = (uint32_t)b[i + 4] |
                ((uint32_t)b[i + 5] << 8) |
                ((uint32_t)b[i + 6] << 16) |
                ((uint32_t)b[i + 7] << 24);
            if (!num || !den) return 0; /* 分子分母均正 */
            if ((uint64_t)num > (uint64_t)den * 3600u)
                return 0; /* 单项 <=3600 秒 */
        }
    }
    if (d->camera_exif_strict_xmp_attr_values &&
        d->camera_exif_ext15_set &&
        d->camera_exif_xml_packet_len) {
        const uint8_t *b = d->camera_exif_xml_packet;
        uint32_t len = d->camera_exif_xml_packet_len, i;
        int in_q = 0;
        static const char *const decls[2] = {
            "xmlns:x=\"", "xmlns:rdf=\""};
        for (i = 0; i < 2; i++) {
            int at;
            if (uk_dv_exif_count_sub(b, len, decls[i]) != 1)
                return 0; /* 缺席或重复声明 */
            at = uk_dv_exif_find_sub(b, len, decls[i]);
            at += (int)strlen(decls[i]);
            if (at >= (int)len || b[at] == '"')
                return 0; /* 声明值非空 */
        }
        for (i = 0; i < len; i++) {
            if (b[i] == '"') { in_q = !in_q; continue; }
            if (in_q && b[i] == '<') return 0; /* 值内裸 '<' */
            if (b[i] == '&') {
                uint32_t j = i + 1;
                if (j < len && b[j] == '#') {
                    int hex = 0, digits = 0;
                    j++;
                    if (j < len && (b[j] == 'x' || b[j] == 'X')) {
                        hex = 1; j++;
                    }
                    while (j < len && ((b[j] >= '0' && b[j] <= '9') ||
                           (hex && ((b[j] >= 'a' && b[j] <= 'f') ||
                                    (b[j] >= 'A' && b[j] <= 'F'))))) {
                        j++; digits++;
                    }
                    if (!digits || j >= len || b[j] != ';')
                        return 0; /* 坏数值实体 */
                    i = j;
                } else {
                    static const char *const ents[5] = {
                        "amp;", "lt;", "gt;", "quot;", "apos;"};
                    int k, ok = 0;
                    for (k = 0; k < 5; k++) {
                        uint32_t el = (uint32_t)strlen(ents[k]);
                        if (j + el <= len &&
                            !memcmp(b + j, ents[k], el)) {
                            ok = 1; i = j + el - 1; break;
                        }
                    }
                    if (!ok) return 0; /* 裸 '&' 或未知实体 */
                }
            }
        }
        if (in_q) return 0; /* 引号不配平 */
    }
    if (d->camera_exif_strict_icc_datetime &&
        d->camera_exif_ext13_set &&
        d->camera_exif_intercolor_profile_len) {
        const uint8_t *p = d->camera_exif_intercolor_profile;
        uint32_t len = d->camera_exif_intercolor_profile_len;
        uint32_t v[6]; int i, leap;
        static const uint8_t mdays[12] = {
            31,28,31,30,31,30,31,31,30,31,30,31};
        if (len < 36) return 0; /* 容纳日期域 */
        for (i = 0; i < 6; i++)
            v[i] = ((uint32_t)p[24 + i * 2] << 8) | p[25 + i * 2];
        if (v[0] < 1990 || v[0] > 2100) return 0; /* 年 */
        if (v[1] < 1 || v[1] > 12) return 0; /* 月 */
        leap = (v[0] % 4 == 0 && v[0] % 100 != 0) ||
               v[0] % 400 == 0;
        if (v[2] < 1 || v[2] > (uint32_t)mdays[v[1] - 1] +
                (v[1] == 2 && leap ? 1u : 0u))
            return 0; /* 日合当月天数 */
        if (v[3] > 23 || v[4] > 59 || v[5] > 59)
            return 0; /* 时分秒 */
    }
    return 1;
}

/* DEVICE-HAL phase36: ext31 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext31_clear_state(uk_dv *d) {
    d->camera_exif_ext31_set = 0;
    d->camera_exif_strict_xmp_element_content = 0;
    d->camera_exif_strict_makernote_entries = 0;
    d->camera_exif_strict_strip_tile_frame_geometry = 0;
    d->camera_exif_ext31_frames = 0;
    d->camera_exif_ext31_rejected = 0;
}
/* DEVICE-HAL phase36: 文本实体合法性 (amp/lt/gt/quot/apos/
 * #十进制/#x十六进制, 以 ';' 收尾); 返回消费长或 0。 */
static uint32_t uk_dv_exif_entity_len(const uint8_t *b,
                                      uint32_t len, uint32_t i) {
    static const char *const ents[5] = {
        "amp;", "lt;", "gt;", "quot;", "apos;"};
    uint32_t j = i + 1; int k;
    if (j < len && b[j] == '#') {
        int hex = 0, digits = 0;
        j++;
        if (j < len && (b[j] == 'x' || b[j] == 'X')) {
            hex = 1; j++;
        }
        while (j < len && ((b[j] >= '0' && b[j] <= '9') ||
               (hex && ((b[j] >= 'a' && b[j] <= 'f') ||
                        (b[j] >= 'A' && b[j] <= 'F'))))) {
            j++; digits++;
        }
        if (!digits || j >= len || b[j] != ';') return 0;
        return j - i + 1;
    }
    for (k = 0; k < 5; k++) {
        uint32_t el = (uint32_t)strlen(ents[k]);
        if (j + el <= len && !memcmp(b + j, ents[k], el))
            return el + 1;
    }
    return 0;
}
/* DEVICE-HAL phase36: 编码期 XMP元素/MakerNote条目/几何
 * 校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext31_consistent(uk_dv *d, uint32_t w,
                                       uint32_t h) {
    if (d->camera_exif_strict_xmp_element_content &&
        d->camera_exif_ext15_set &&
        d->camera_exif_xml_packet_len) {
        const uint8_t *b = d->camera_exif_xml_packet;
        uint32_t len = d->camera_exif_xml_packet_len, i = 0;
        char stack[16][33]; int depth = 0;
        int desc_seen = 0, desc_content = 0, desc_depth = -1;
        while (i < len) {
            if (b[i] != '<') {
                uint32_t start = i;
                while (i < len && b[i] != '<') {
                    if (b[i] < 0x20 && b[i] != '\t' &&
                        b[i] != '\n' && b[i] != '\r')
                        return 0; /* 文本 C0 控制 */
                    if (b[i] == '&') {
                        uint32_t el =
                            uk_dv_exif_entity_len(b, len, i);
                        if (!el) return 0; /* 裸 '&'/未知实体 */
                        i += el; continue;
                    }
                    if (b[i] == ']' && i + 2 < len &&
                        b[i + 1] == ']' && b[i + 2] == '>')
                        return 0; /* 文本 ']]>' */
                    i++;
                }
                if (desc_depth >= 0 && depth > desc_depth) {
                    uint32_t k;
                    for (k = start; k < i; k++)
                        if (b[k] != ' ' && b[k] != '\t' &&
                            b[k] != '\n' && b[k] != '\r')
                            desc_content = 1;
                }
                continue;
            }
            /* 标签面 */
            if (i + 1 >= len) return 0;
            if (b[i + 1] == '?') { /* 处理指令 <?...?> */
                uint32_t j = i + 2;
                while (j + 1 < len &&
                       !(b[j] == '?' && b[j + 1] == '>')) j++;
                if (j + 1 >= len) return 0;
                i = j + 2; continue;
            }
            if (b[i + 1] == '!') {
                if (i + 3 < len && !memcmp(b + i, "<!--", 4)) {
                    uint32_t j = i + 4;
                    while (j + 2 < len &&
                           memcmp(b + j, "-->", 3)) j++;
                    if (j + 2 >= len) return 0;
                    i = j + 3; continue;
                }
                if (i + 8 < len &&
                    !memcmp(b + i, "<![CDATA[", 9)) {
                    uint32_t j = i + 9;
                    while (j + 2 < len &&
                           memcmp(b + j, "]]>", 3)) j++;
                    if (j + 2 >= len) return 0;
                    if (desc_depth >= 0 && depth > desc_depth &&
                        j > i + 9) desc_content = 1;
                    i = j + 3; continue;
                }
                return 0; /* 其余 <! 形不收 */
            }
            if (b[i + 1] == '/') { /* 闭标签须与栈顶配平 */
                uint32_t j = i + 2, nl = 0; char name[33];
                while (j < len && ((b[j] >= 'A' && b[j] <= 'Z') ||
                       (b[j] >= 'a' && b[j] <= 'z') ||
                       (b[j] >= '0' && b[j] <= '9') ||
                       b[j] == '_' || b[j] == '-' ||
                       b[j] == '.' || b[j] == ':')) {
                    if (nl >= 32) return 0;
                    name[nl++] = (char)b[j++];
                }
                name[nl] = 0;
                while (j < len && (b[j] == ' ' || b[j] == '\t' ||
                       b[j] == '\n' || b[j] == '\r')) j++;
                if (!nl || j >= len || b[j] != '>') return 0;
                if (!depth || strcmp(stack[depth - 1], name))
                    return 0; /* 错配闭合 */
                depth--;
                if (desc_depth == depth) desc_depth = -1;
                i = j + 1; continue;
            }
            { /* 开标签/自闭合 */
                uint32_t j = i + 1, nl = 0, name_end;
                char name[33]; int quote = 0, self_close = 0;
                if (!((b[j] >= 'A' && b[j] <= 'Z') ||
                      (b[j] >= 'a' && b[j] <= 'z') || b[j] == '_'))
                    return 0; /* 裸 '<' 非标签 */
                while (j < len && ((b[j] >= 'A' && b[j] <= 'Z') ||
                       (b[j] >= 'a' && b[j] <= 'z') ||
                       (b[j] >= '0' && b[j] <= '9') ||
                       b[j] == '_' || b[j] == '-' ||
                       b[j] == '.' || b[j] == ':')) {
                    if (nl >= 32) return 0;
                    name[nl++] = (char)b[j++];
                }
                name[nl] = 0; name_end = j;
                while (j < len) {
                    if (quote) {
                        if (b[j] == quote) quote = 0;
                    } else if (b[j] == '"' || b[j] == '\'')
                        quote = b[j];
                    else if (b[j] == '>') break;
                    else if (b[j] == '<') return 0;
                    j++;
                }
                if (j >= len || quote) return 0; /* 标签未闭 */
                if (j > name_end && b[j - 1] == '/')
                    self_close = 1;
                if (desc_depth >= 0 && depth > desc_depth)
                    desc_content = 1; /* Description 子元素 */
                if (!strcmp(name, "rdf:Description")) {
                    uint32_t k; int has_attr = 0;
                    desc_seen = 1;
                    for (k = name_end; k < j; k++)
                        if (b[k] != ' ' && b[k] != '\t' &&
                            b[k] != '\n' && b[k] != '\r' &&
                            !(self_close && k == j - 1))
                            has_attr = 1;
                    if (has_attr) desc_content = 1;
                    if (!self_close) desc_depth = depth;
                }
                if (!self_close) {
                    if (depth >= 16) return 0; /* 嵌套过深 */
                    strcpy(stack[depth++], name);
                }
                i = j + 1;
            }
        }
        if (depth) return 0; /* 元素未闭合 */
        if (!desc_seen || !desc_content)
            return 0; /* Description 缺席或空内容 */
    }
    if (d->camera_exif_strict_makernote_entries &&
        d->camera_exif_ext8_set &&
        d->camera_exif_maker_note_len) {
        const uint8_t *b = d->camera_exif_maker_note;
        uint32_t len = d->camera_exif_maker_note_len;
        static const uint8_t tsize[13] = {
            0,1,1,2,4,8,1,1,2,4,8,4,8};
        int le = len >= 4 && b[0] == 'I' && b[1] == 'I' &&
                 b[2] == 42 && b[3] == 0;
        int be = len >= 4 && b[0] == 'M' && b[1] == 'M' &&
                 b[2] == 0 && b[3] == 42;
        uint32_t off, seen[4]; int chain;
        if (!le && !be) return 0; /* 厂商不透明形拒 */
        if (len < 8) return 0;
        off = le ? (uint32_t)b[4] | ((uint32_t)b[5] << 8) |
                   ((uint32_t)b[6] << 16) |
                   ((uint32_t)b[7] << 24)
                 : ((uint32_t)b[4] << 24) |
                   ((uint32_t)b[5] << 16) |
                   ((uint32_t)b[6] << 8) | b[7];
        for (chain = 0; off; chain++) {
            uint32_t count, next, prev_tag = 0, i;
            int k;
            if (chain >= 4) return 0; /* IFD 链过长 */
            for (k = 0; k < chain; k++)
                if (seen[k] == off) return 0; /* IFD 环 */
            seen[chain] = off;
            if (off < 8 || off + 2 > len) return 0;
            count = le ? (uint32_t)b[off] |
                         ((uint32_t)b[off + 1] << 8)
                       : ((uint32_t)b[off] << 8) | b[off + 1];
            if (!count) return 0; /* 空 IFD */
            if (off + 2 + count * 12 + 4 > len) return 0;
            for (i = 0; i < count; i++) {
                const uint8_t *e = b + off + 2 + i * 12;
                uint32_t tag = le ? (uint32_t)e[0] |
                                    ((uint32_t)e[1] << 8)
                                  : ((uint32_t)e[0] << 8) | e[1];
                uint32_t type = le ? (uint32_t)e[2] |
                                     ((uint32_t)e[3] << 8)
                                   : ((uint32_t)e[2] << 8) | e[3];
                uint32_t cnt = le ? (uint32_t)e[4] |
                                    ((uint32_t)e[5] << 8) |
                                    ((uint32_t)e[6] << 16) |
                                    ((uint32_t)e[7] << 24)
                                  : ((uint32_t)e[4] << 24) |
                                    ((uint32_t)e[5] << 16) |
                                    ((uint32_t)e[6] << 8) | e[7];
                uint64_t total;
                if (!tag || tag <= prev_tag)
                    return 0; /* 重复/乱序 tag */
                prev_tag = tag;
                if (type < 1 || type > 12 || !cnt) return 0;
                total = (uint64_t)cnt * tsize[type];
                if (total > 4) {
                    uint32_t voff = le ?
                        (uint32_t)e[8] | ((uint32_t)e[9] << 8) |
                        ((uint32_t)e[10] << 16) |
                        ((uint32_t)e[11] << 24)
                      : ((uint32_t)e[8] << 24) |
                        ((uint32_t)e[9] << 16) |
                        ((uint32_t)e[10] << 8) | e[11];
                    if (voff < 8 ||
                        (voff < off + 2 + count * 12 + 4 &&
                         (uint64_t)voff + total > off) ||
                        (uint64_t)voff + total > len)
                        return 0; /* 值偏移落表/越界 */
                }
            }
            { const uint8_t *e = b + off + 2 + count * 12;
              next = le ? (uint32_t)e[0] | ((uint32_t)e[1] << 8) |
                          ((uint32_t)e[2] << 16) |
                          ((uint32_t)e[3] << 24)
                        : ((uint32_t)e[0] << 24) |
                          ((uint32_t)e[1] << 16) |
                          ((uint32_t)e[2] << 8) | e[3]; }
            off = next;
        }
        if (!chain) return 0; /* 无 IFD */
    }
    if (d->camera_exif_strict_strip_tile_frame_geometry &&
        d->camera_exif_ext16_set) {
        if (d->camera_exif_rows_per_strip &&
            d->camera_exif_tile_width)
            return 0; /* 条带瓷砖同在场 */
        if (d->camera_exif_rows_per_strip > h)
            return 0; /* 条带行数超帧高 */
        if (d->camera_exif_tile_width > w ||
            d->camera_exif_tile_length > h)
            return 0; /* 瓷砖尺寸超帧 */
    }
    return 1;
}
/* DEVICE-HAL phase37: ext32 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext32_clear_state(uk_dv *d) {
    d->camera_exif_ext32_set = 0;
    d->camera_exif_strict_xmp_namespace_dupattr = 0;
    d->camera_exif_strict_icc_tag_table = 0;
    d->camera_exif_strict_strip_tile_exact_coverage = 0;
    d->camera_exif_ext32_frames = 0;
    d->camera_exif_ext32_rejected = 0;
}
/* DEVICE-HAL phase37: XML 名字形 (至多一冒号两段非空) */
static int uk_dv_exif_qname_ok(const char *name) {
    int i, colons = 0, len = (int)strlen(name);
    if (!len || len > 32) return 0;
    if (!((name[0] >= 'A' && name[0] <= 'Z') ||
          (name[0] >= 'a' && name[0] <= 'z') || name[0] == '_'))
        return 0;
    for (i = 0; i < len; i++) {
        char c = name[i];
        if (c == ':') {
            colons++;
            if (i == 0 || i == len - 1) return 0;
        } else if (!((c >= 'A' && c <= 'Z') ||
                     (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9') ||
                     c == '_' || c == '-' || c == '.'))
            return 0;
    }
    return colons <= 1;
}
static int uk_dv_exif_prefix_of(const char *name, char *out) {
    const char *c = strchr(name, ':');
    size_t n;
    if (!c) return 0;
    n = (size_t)(c - name);
    if (n >= 17) return -1;
    memcpy(out, name, n); out[n] = 0;
    return 1;
}
/* DEVICE-HAL phase37: 编码期 XMP命名空间/ICC tag表/整除
 * 覆盖校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext32_consistent(uk_dv *d, uint32_t w,
                                       uint32_t h) {
    if (d->camera_exif_strict_xmp_namespace_dupattr &&
        d->camera_exif_ext15_set &&
        d->camera_exif_xml_packet_len) {
        const uint8_t *b = d->camera_exif_xml_packet;
        uint32_t len = d->camera_exif_xml_packet_len, i = 0;
        char elem[16][33], decl[16][8][17];
        int ndecl[16], depth = 0;
        memset(ndecl, 0, sizeof(ndecl));
        while (i < len) {
            if (b[i] != '<') { /* 文本跳至标签 */
                while (i < len && b[i] != '<') i++;
                continue;
            }
            if (i + 1 >= len) return 0;
            if (b[i + 1] == '?') {
                uint32_t j = i + 2;
                while (j + 1 < len &&
                       !(b[j] == '?' && b[j + 1] == '>')) j++;
                if (j + 1 >= len) return 0;
                i = j + 2; continue;
            }
            if (b[i + 1] == '!') {
                if (i + 3 < len && !memcmp(b + i, "<!--", 4)) {
                    uint32_t j = i + 4;
                    while (j + 2 < len &&
                           memcmp(b + j, "-->", 3)) j++;
                    if (j + 2 >= len) return 0;
                    i = j + 3; continue;
                }
                if (i + 8 < len &&
                    !memcmp(b + i, "<![CDATA[", 9)) {
                    uint32_t j = i + 9;
                    while (j + 2 < len &&
                           memcmp(b + j, "]]>", 3)) j++;
                    if (j + 2 >= len) return 0;
                    i = j + 3; continue;
                }
                return 0;
            }
            if (b[i + 1] == '/') { /* 闭标签配平出栈 */
                uint32_t j = i + 2, nl = 0; char name[33];
                while (j < len && b[j] != '>' && b[j] != ' ' &&
                       b[j] != '\t' && b[j] != '\n' &&
                       b[j] != '\r') {
                    if (nl >= 32) return 0;
                    name[nl++] = (char)b[j++];
                }
                name[nl] = 0;
                while (j < len && (b[j] == ' ' || b[j] == '\t' ||
                       b[j] == '\n' || b[j] == '\r')) j++;
                if (!uk_dv_exif_qname_ok(name) || j >= len ||
                    b[j] != '>' || !depth ||
                    strcmp(elem[depth - 1], name))
                    return 0;
                depth--; i = j + 1; continue;
            }
            { /* 开标签: 解析名与属性表 */
                uint32_t j = i + 1, nl = 0;
                char name[33], aname[16][33], aval[16][257];
                char cur_decl[8][17]; int nattr = 0, ncur = 0;
                int self_close = 0, k, m;
                while (j < len && b[j] != '>' && b[j] != '/' &&
                       b[j] != ' ' && b[j] != '\t' &&
                       b[j] != '\n' && b[j] != '\r') {
                    if (nl >= 32) return 0;
                    name[nl++] = (char)b[j++];
                }
                name[nl] = 0;
                if (!uk_dv_exif_qname_ok(name)) return 0;
                for (;;) {
                    uint32_t al = 0, vl = 0; int quote;
                    while (j < len && (b[j] == ' ' ||
                           b[j] == '\t' || b[j] == '\n' ||
                           b[j] == '\r')) j++;
                    if (j >= len) return 0;
                    if (b[j] == '>') { j++; break; }
                    if (b[j] == '/') {
                        if (j + 1 >= len || b[j + 1] != '>')
                            return 0;
                        self_close = 1; j += 2; break;
                    }
                    if (nattr >= 16) return 0;
                    while (j < len && b[j] != '=' &&
                           b[j] != ' ' && b[j] != '\t' &&
                           b[j] != '\n' && b[j] != '\r' &&
                           b[j] != '>' && b[j] != '/') {
                        if (al >= 32) return 0;
                        aname[nattr][al++] = (char)b[j++];
                    }
                    aname[nattr][al] = 0;
                    if (!uk_dv_exif_qname_ok(aname[nattr]))
                        return 0;
                    while (j < len && (b[j] == ' ' ||
                           b[j] == '\t' || b[j] == '\n' ||
                           b[j] == '\r')) j++;
                    if (j >= len || b[j] != '=') return 0;
                    j++;
                    while (j < len && (b[j] == ' ' ||
                           b[j] == '\t' || b[j] == '\n' ||
                           b[j] == '\r')) j++;
                    if (j >= len || (b[j] != '"' && b[j] != '\''))
                        return 0;
                    quote = b[j++];
                    while (j < len && b[j] != quote) {
                        if (b[j] == '<' || vl >= 256) return 0;
                        aval[nattr][vl++] = (char)b[j++];
                    }
                    if (j >= len) return 0;
                    aval[nattr][vl] = 0; j++;
                    for (k = 0; k < nattr; k++)
                        if (!strcmp(aname[k], aname[nattr]))
                            return 0; /* 属性重复 */
                    nattr++;
                }
                /* 本元素命名空间声明先收集 (作用域含自身) */
                for (k = 0; k < nattr; k++) {
                    if (!strcmp(aname[k], "xmlns")) {
                        if (!strcmp(aval[k],
                            "http://www.w3.org/2000/xmlns/"))
                            return 0;
                        continue;
                    }
                    if (!strncmp(aname[k], "xmlns:", 6)) {
                        const char *pfx = aname[k] + 6;
                        if (!*pfx || strlen(pfx) >= 17 ||
                            !strcmp(pfx, "xmlns"))
                            return 0; /* xmlns:xmlns 拒 */
                        if (!aval[k][0]) return 0; /* URI 空 */
                        if (!strcmp(aval[k],
                            "http://www.w3.org/2000/xmlns/"))
                            return 0;
                        if (!strcmp(pfx, "xml") &&
                            strcmp(aval[k],
                            "http://www.w3.org/XML/1998/namespace"))
                            return 0; /* xml 前缀 URI 定版 */
                        if (strcmp(pfx, "xml") &&
                            !strcmp(aval[k],
                            "http://www.w3.org/XML/1998/namespace"))
                            return 0;
                        if (ncur >= 8) return 0;
                        strcpy(cur_decl[ncur++], pfx);
                    }
                }
                /* 元素与属性前缀须已声明 (自身+祖先+xml) */
                for (k = -1; k < nattr; k++) {
                    const char *nm = k < 0 ? name : aname[k];
                    char pfx[17]; int has, found = 0, dd;
                    if (k >= 0 && (!strcmp(nm, "xmlns") ||
                        !strncmp(nm, "xmlns:", 6)))
                        continue;
                    has = uk_dv_exif_prefix_of(nm, pfx);
                    if (has < 0) return 0;
                    if (!has) continue;
                    if (!strcmp(pfx, "xmlns")) return 0;
                    if (!strcmp(pfx, "xml")) continue;
                    for (m = 0; m < ncur; m++)
                        if (!strcmp(cur_decl[m], pfx))
                            found = 1;
                    for (dd = 0; dd < depth && !found; dd++)
                        for (m = 0; m < ndecl[dd]; m++)
                            if (!strcmp(decl[dd][m], pfx))
                                found = 1;
                    if (!found) return 0; /* 前缀未声明 */
                }
                if (!self_close) {
                    if (depth >= 16) return 0;
                    strcpy(elem[depth], name);
                    ndecl[depth] = ncur;
                    for (k = 0; k < ncur; k++)
                        strcpy(decl[depth][k], cur_decl[k]);
                    depth++;
                }
                i = j;
            }
        }
        if (depth) return 0; /* 元素未闭合 */
    }
    if (d->camera_exif_strict_icc_tag_table &&
        d->camera_exif_ext13_set &&
        d->camera_exif_intercolor_profile_len) {
        const uint8_t *p = d->camera_exif_intercolor_profile;
        uint32_t len = d->camera_exif_intercolor_profile_len;
        uint32_t count, table_end, i, j;
        if (len < 132) return 0; /* 真头 128+计数 */
        count = ((uint32_t)p[128] << 24) |
                ((uint32_t)p[129] << 16) |
                ((uint32_t)p[130] << 8) | p[131];
        if (!count || count > 16) return 0;
        table_end = 132 + count * 12;
        if (table_end > len) return 0; /* tag 表越界 */
        for (i = 0; i < count; i++) {
            const uint8_t *e = p + 132 + i * 12;
            uint32_t off = ((uint32_t)e[4] << 24) |
                           ((uint32_t)e[5] << 16) |
                           ((uint32_t)e[6] << 8) | e[7];
            uint32_t size = ((uint32_t)e[8] << 24) |
                            ((uint32_t)e[9] << 16) |
                            ((uint32_t)e[10] << 8) | e[11];
            int all_space = 1, k;
            for (k = 0; k < 4; k++) {
                if (e[k] < 0x20 || e[k] > 0x7e) return 0;
                if (e[k] != ' ') all_space = 0;
            }
            if (all_space) return 0; /* 签名全空 */
            for (j = 0; j < i; j++)
                if (!memcmp(p + 132 + j * 12, e, 4))
                    return 0; /* tag 签名重复 */
            if (off % 4 || off < table_end || size < 8 ||
                (uint64_t)off + size > len)
                return 0; /* 偏移落表/未对齐/尺寸越界 */
            for (k = 0; k < 4; k++)
                if (p[off + k] < 0x20 || p[off + k] > 0x7e)
                    return 0; /* 数据类型签名 */
            if (p[off + 4] || p[off + 5] || p[off + 6] ||
                p[off + 7])
                return 0; /* 数据保留字节须零 */
            for (j = 0; j < i; j++) {
                const uint8_t *e2 = p + 132 + j * 12;
                uint32_t off2 = ((uint32_t)e2[4] << 24) |
                                ((uint32_t)e2[5] << 16) |
                                ((uint32_t)e2[6] << 8) | e2[7];
                uint32_t size2 = ((uint32_t)e2[8] << 24) |
                                 ((uint32_t)e2[9] << 16) |
                                 ((uint32_t)e2[10] << 8) | e2[11];
                if (off == off2 && size == size2)
                    continue; /* 完全同区共享放行 */
                if ((uint64_t)off < (uint64_t)off2 + size2 &&
                    (uint64_t)off2 < (uint64_t)off + size)
                    return 0; /* 数据区部分重叠 */
            }
        }
    }
    if (d->camera_exif_strict_strip_tile_exact_coverage &&
        d->camera_exif_ext16_set) {
        if (d->camera_exif_rows_per_strip &&
            d->camera_exif_tile_width)
            return 0; /* 条带瓷砖同在场 */
        if (d->camera_exif_rows_per_strip &&
            h % d->camera_exif_rows_per_strip)
            return 0; /* 条带不整除帧高 */
        if (d->camera_exif_tile_width &&
            (w % d->camera_exif_tile_width ||
             h % d->camera_exif_tile_length))
            return 0; /* 瓷砖不整除帧 */
    }
    return 1;
}

/* DEVICE-HAL phase38: ext33 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext33_clear_state(uk_dv *d) {
    d->camera_exif_ext33_set = 0;
    d->camera_exif_strict_icc_tag_semantics = 0;
    d->camera_exif_strict_transfer_channel_match = 0;
    d->camera_exif_strict_makernote_vendor_header = 0;
    d->camera_exif_ext33_frames = 0;
    d->camera_exif_ext33_rejected = 0;
}
static uint32_t uk_dv_exif_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
/* DEVICE-HAL phase38: ICC mluc 型数据语义 (记录表/串在界内) */
static int uk_dv_exif_mluc_ok(const uint8_t *q, uint32_t size) {
    uint32_t nrec, recsize, i;
    if (size < 16) return 0;
    nrec = uk_dv_exif_be32(q + 8);
    recsize = uk_dv_exif_be32(q + 12);
    if (!nrec || nrec > 16 || recsize < 12 ||
        16 + (uint64_t)nrec * recsize > size) return 0;
    for (i = 0; i < nrec; i++) {
        const uint8_t *r = q + 16 + i * recsize;
        uint32_t slen = uk_dv_exif_be32(r + 4);
        uint32_t soff = uk_dv_exif_be32(r + 8);
        if (!slen || slen % 2 ||
            (uint64_t)soff + slen > size) return 0;
    }
    return 1;
}
/* DEVICE-HAL phase38: 编码期 ICC tag语义/单通道Transfer/
 * MakerNote厂商头校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext33_consistent(uk_dv *d) {
    if (d->camera_exif_strict_icc_tag_semantics &&
        d->camera_exif_ext13_set &&
        d->camera_exif_intercolor_profile_len) {
        const uint8_t *p = d->camera_exif_intercolor_profile;
        uint32_t len = d->camera_exif_intercolor_profile_len;
        uint32_t count, table_end, i;
        int has_desc = 0, has_wtpt = 0;
        if (len < 132) return 0;
        count = uk_dv_exif_be32(p + 128);
        if (!count || count > 16) return 0;
        table_end = 132 + count * 12;
        if (table_end > len) return 0;
        for (i = 0; i < count; i++) {
            const uint8_t *e = p + 132 + i * 12;
            uint32_t off = uk_dv_exif_be32(e + 4);
            uint32_t size = uk_dv_exif_be32(e + 8);
            const uint8_t *q;
            if (off % 4 || off < table_end || size < 8 ||
                (uint64_t)off + size > len) return 0;
            q = p + off;
            if (q[4] || q[5] || q[6] || q[7]) return 0;
            if (!memcmp(e, "desc", 4)) {
                has_desc = 1;
                if (!memcmp(q, "desc", 4)) {
                    uint32_t ac = size >= 12 ?
                        uk_dv_exif_be32(q + 8) : 0, k;
                    if (!ac || 12 + (uint64_t)ac > size)
                        return 0; /* ASCII 计数越界 */
                    for (k = 0; k + 1 < ac; k++)
                        if (q[12 + k] < 0x20 || q[12 + k] > 0x7e)
                            return 0;
                    if (q[12 + ac - 1]) return 0; /* 须 NUL 终止 */
                } else if (!memcmp(q, "mluc", 4)) {
                    if (!uk_dv_exif_mluc_ok(q, size)) return 0;
                } else return 0; /* desc 型须 desc/mluc */
            } else if (!memcmp(e, "wtpt", 4) ||
                       !memcmp(e, "bkpt", 4) ||
                       !memcmp(e, "rXYZ", 4) ||
                       !memcmp(e, "gXYZ", 4) ||
                       !memcmp(e, "bXYZ", 4)) {
                int k;
                if (!memcmp(e, "wtpt", 4)) has_wtpt = 1;
                if (memcmp(q, "XYZ ", 4) || size < 20)
                    return 0; /* XYZ 型尺寸 */
                for (k = 0; k < 3; k++)
                    if ((int32_t)uk_dv_exif_be32(q + 8 + k * 4) < 0)
                        return 0; /* 分量非负 */
                if (!memcmp(e, "wtpt", 4)) {
                    uint32_t y = uk_dv_exif_be32(q + 12);
                    if (!y || y > 0x20000u) return 0; /* Y in (0,2] */
                }
            } else if (!memcmp(e, "rTRC", 4) ||
                       !memcmp(e, "gTRC", 4) ||
                       !memcmp(e, "bTRC", 4) ||
                       !memcmp(e, "kTRC", 4)) {
                if (!memcmp(q, "curv", 4)) {
                    uint32_t cn = size >= 12 ?
                        uk_dv_exif_be32(q + 8) : 0;
                    if (size != 12 + cn * 2) return 0;
                } else if (!memcmp(q, "para", 4)) {
                    static const uint32_t need[5] =
                        {12, 20, 24, 28, 32};
                    uint32_t ft = size >= 12 ?
                        ((uint32_t)q[8] << 8) | q[9] : 99;
                    if (ft > 4 || size < need[ft]) return 0;
                } else return 0; /* TRC 型须 curv/para */
            } else if (!memcmp(e, "cprt", 4)) {
                if (!memcmp(q, "text", 4)) {
                    uint32_t k;
                    if (size < 9 || q[size - 1]) return 0;
                    for (k = 8; k + 1 < size; k++)
                        if (q[k] < 0x20 || q[k] > 0x7e)
                            return 0;
                } else if (!memcmp(q, "mluc", 4)) {
                    if (!uk_dv_exif_mluc_ok(q, size)) return 0;
                } else return 0; /* cprt 型须 text/mluc */
            }
        }
        if ((!memcmp(p + 12, "mntr", 4) ||
             !memcmp(p + 12, "scnr", 4) ||
             !memcmp(p + 12, "prtr", 4)) &&
            (!has_desc || !has_wtpt))
            return 0; /* 必备 desc+wtpt */
    }
    if (d->camera_exif_strict_transfer_channel_match) {
        uint32_t transfer = d->camera_exif_ext15_set ?
            d->camera_exif_transfer_count : 0;
        int transfer_range = d->camera_exif_ext15_set &&
            (d->camera_exif_transfer_range[0] ||
             d->camera_exif_transfer_range[1] ||
             d->camera_exif_transfer_range[2] ||
             d->camera_exif_transfer_range[3] ||
             d->camera_exif_transfer_range[4] ||
             d->camera_exif_transfer_range[5]);
        if (transfer) {
            uint32_t channels = transfer / 256;
            int has_photo = d->camera_exif_ext10_set &&
                d->camera_exif_photometric >= 0;
            if (!has_photo || uk_dv_exif_photometric_components(
                    d->camera_exif_photometric) != channels)
                return 0; /* 通道数须合光度分量 */
            if (d->camera_exif_ext10_set &&
                d->camera_exif_samples_per_pixel > 0 &&
                (uint32_t)d->camera_exif_samples_per_pixel <
                    channels)
                return 0; /* 样本数不足通道 */
        }
        if (transfer_range && !transfer) return 0;
    }
    if (d->camera_exif_strict_makernote_vendor_header &&
        d->camera_exif_ext8_set &&
        d->camera_exif_maker_note_len) {
        const uint8_t *b = d->camera_exif_maker_note;
        uint32_t len = d->camera_exif_maker_note_len;
        /* 条目计数形: 头后小端 u16 计数, 表在界内 */
        struct { const char *hdr; uint32_t hlen; } vendors[] = {
            {"Canon\0", 6}, {"OLYMP\0", 6},
            {"OM SYSTEM\0", 10}, {"SONY DSC \0", 10},
            {"Panasonic\0", 10}, {"PENTAX \0", 8},
            {"AOC\0", 4} };
        int ok = 0;
        size_t vi;
        for (vi = 0; vi < sizeof(vendors) / sizeof(vendors[0]);
             vi++) {
            uint32_t hl = vendors[vi].hlen, cnt;
            if (len < hl + 2 ||
                memcmp(b, vendors[vi].hdr, hl)) continue;
            cnt = (uint32_t)b[hl] | ((uint32_t)b[hl + 1] << 8);
            if (cnt && hl + 2 + (uint64_t)cnt * 12 + 4 <= len)
                ok = 1;
            break;
        }
        if (!ok && len >= 18 && !memcmp(b, "Nikon\0", 6)) {
            /* Nikon: 版本 2B 后 TIFF 形, IFD 偏移在界内 */
            const uint8_t *t = b + 10;
            uint32_t tl = len - 10, ifd;
            int le;
            if (tl >= 8 &&
                ((!memcmp(t, "II*\0", 4) && (le = 1)) ||
                 (!memcmp(t, "MM\0*", 4) && !(le = 0)))) {
                ifd = le ? (uint32_t)t[4] | ((uint32_t)t[5] << 8) |
                      ((uint32_t)t[6] << 16) |
                      ((uint32_t)t[7] << 24)
                    : uk_dv_exif_be32(t + 4);
                if (ifd >= 8 && ifd + 2 <= tl) {
                    uint32_t cnt = le ?
                        (uint32_t)t[ifd] |
                        ((uint32_t)t[ifd + 1] << 8)
                        : ((uint32_t)t[ifd] << 8) | t[ifd + 1];
                    if (cnt && ifd + 2 + (uint64_t)cnt * 12 + 4
                        <= tl) ok = 1;
                }
            }
        }
        if (!ok && len >= 16 && !memcmp(b, "FUJIFILM", 8)) {
            uint32_t ifd = (uint32_t)b[12] |
                ((uint32_t)b[13] << 8) |
                ((uint32_t)b[14] << 16) |
                ((uint32_t)b[15] << 24);
            if (ifd >= 12 && ifd + 2 <= len) {
                uint32_t cnt = (uint32_t)b[ifd] |
                    ((uint32_t)b[ifd + 1] << 8);
                if (cnt && ifd + 2 + (uint64_t)cnt * 12 + 4 <= len)
                    ok = 1;
            }
        }
        if (!ok) return 0; /* 无已知厂商头形 */
    }
    return 1;
}

/* DEVICE-HAL phase39: ext34 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext34_clear_state(uk_dv *d) {
    d->camera_exif_ext34_set = 0;
    d->camera_exif_strict_makernote_vendor_entries = 0;
    d->camera_exif_strict_icc_mluc_records = 0;
    d->camera_exif_strict_jpeg_proc_linkage = 0;
    d->camera_exif_ext34_frames = 0;
    d->camera_exif_ext34_rejected = 0;
}
/* DEVICE-HAL phase39: 厂商条目表校验 (base 为偏移原点在
 * MakerNote 内的位置, limit 为相对 base 的界, le 字节序;
 * table 相对 base, next 链逐表同校验 <=4 无环) */
static int uk_dv_exif_vendor_table_ok(const uint8_t *b, uint32_t base,
                                      uint32_t limit, uint32_t table,
                                      int le) {
    static const uint8_t tsize[13] = {
        0,1,1,2,4,8,1,1,2,4,8,4,8};
    uint32_t seen[4]; int chain;
    for (chain = 0; table; chain++) {
        uint32_t count, next, prev_tag = 0, i, tend;
        int k;
        if (chain >= 4) return 0; /* IFD 链过长 */
        for (k = 0; k < chain; k++)
            if (seen[k] == table) return 0; /* IFD 环 */
        seen[chain] = table;
        if (table + 2 > limit) return 0;
        count = le ? (uint32_t)b[base + table] |
                     ((uint32_t)b[base + table + 1] << 8)
                   : ((uint32_t)b[base + table] << 8) |
                     b[base + table + 1];
        if (!count || table + 2 + (uint64_t)count * 12 + 4 > limit)
            return 0; /* 空表/表越界 */
        tend = table + 2 + count * 12 + 4;
        for (i = 0; i < count; i++) {
            const uint8_t *e = b + base + table + 2 + i * 12;
            uint32_t tag = le ? (uint32_t)e[0] |
                                 ((uint32_t)e[1] << 8)
                               : ((uint32_t)e[0] << 8) | e[1];
            uint32_t type = le ? (uint32_t)e[2] |
                                  ((uint32_t)e[3] << 8)
                                : ((uint32_t)e[2] << 8) | e[3];
            uint32_t cnt = le ? (uint32_t)e[4] |
                                 ((uint32_t)e[5] << 8) |
                                 ((uint32_t)e[6] << 16) |
                                 ((uint32_t)e[7] << 24)
                               : uk_dv_exif_be32(e + 4);
            uint64_t total;
            if (!tag || tag <= prev_tag) return 0; /* 重复/乱序 */
            prev_tag = tag;
            if (type < 1 || type > 12 || !cnt) return 0;
            total = (uint64_t)cnt * tsize[type];
            if (total > 4) {
                uint32_t voff = le ?
                    (uint32_t)e[8] | ((uint32_t)e[9] << 8) |
                    ((uint32_t)e[10] << 16) |
                    ((uint32_t)e[11] << 24)
                  : uk_dv_exif_be32(e + 8);
                if ((uint64_t)voff + total > limit ||
                    (voff < tend &&
                     (uint64_t)voff + total > table))
                    return 0; /* 值偏移落表/越界 */
            }
        }
        { const uint8_t *e = b + base + table + 2 + count * 12;
          next = le ? (uint32_t)e[0] | ((uint32_t)e[1] << 8) |
                      ((uint32_t)e[2] << 16) |
                      ((uint32_t)e[3] << 24)
                    : uk_dv_exif_be32(e); }
        table = next;
    }
    return chain > 0;
}
/* DEVICE-HAL phase39: 编码期厂商条目/mluc记录/JPEG过程
 * 校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext34_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_vendor_entries &&
        d->camera_exif_ext8_set &&
        d->camera_exif_maker_note_len) {
        const uint8_t *b = d->camera_exif_maker_note;
        uint32_t len = d->camera_exif_maker_note_len;
        struct { const char *hdr; uint32_t hlen; } vendors[] = {
            {"Canon\0", 6}, {"OLYMP\0", 6},
            {"OM SYSTEM\0", 10}, {"SONY DSC \0", 10},
            {"Panasonic\0", 10}, {"PENTAX \0", 8},
            {"AOC\0", 4} };
        int ok = 0;
        size_t vi;
        for (vi = 0; vi < sizeof(vendors) / sizeof(vendors[0]);
             vi++) {
            uint32_t hl = vendors[vi].hlen;
            if (len < hl + 2 ||
                memcmp(b, vendors[vi].hdr, hl)) continue;
            ok = uk_dv_exif_vendor_table_ok(b, 0, len, hl, 1);
            break;
        }
        if (!ok && len >= 18 && !memcmp(b, "Nikon\0", 6)) {
            const uint8_t *t = b + 10;
            uint32_t tl = len - 10, ifd;
            int le;
            if (tl >= 8 &&
                ((!memcmp(t, "II*\0", 4) && (le = 1)) ||
                 (!memcmp(t, "MM\0*", 4) && !(le = 0)))) {
                ifd = le ? (uint32_t)t[4] | ((uint32_t)t[5] << 8) |
                      ((uint32_t)t[6] << 16) |
                      ((uint32_t)t[7] << 24)
                    : uk_dv_exif_be32(t + 4);
                if (ifd >= 8)
                    ok = uk_dv_exif_vendor_table_ok(
                        b, 10, tl, ifd, le);
            }
        }
        if (!ok && len >= 16 && !memcmp(b, "FUJIFILM", 8)) {
            uint32_t ifd = (uint32_t)b[12] |
                ((uint32_t)b[13] << 8) |
                ((uint32_t)b[14] << 16) |
                ((uint32_t)b[15] << 24);
            if (ifd >= 12)
                ok = uk_dv_exif_vendor_table_ok(b, 0, len, ifd, 1);
        }
        if (!ok) return 0; /* 无厂商头/条目不成立 */
    }
    if (d->camera_exif_strict_icc_mluc_records &&
        d->camera_exif_ext13_set &&
        d->camera_exif_intercolor_profile_len) {
        const uint8_t *p = d->camera_exif_intercolor_profile;
        uint32_t len = d->camera_exif_intercolor_profile_len;
        uint32_t count, table_end, i;
        if (len < 132) return 0;
        count = uk_dv_exif_be32(p + 128);
        if (!count || count > 16) return 0;
        table_end = 132 + count * 12;
        if (table_end > len) return 0;
        for (i = 0; i < count; i++) {
            const uint8_t *e = p + 132 + i * 12;
            uint32_t off, size, nrec, recsize, r;
            const uint8_t *q;
            if (memcmp(e, "desc", 4) && memcmp(e, "cprt", 4))
                continue;
            off = uk_dv_exif_be32(e + 4);
            size = uk_dv_exif_be32(e + 8);
            if (off % 4 || off < table_end || size < 8 ||
                (uint64_t)off + size > len) return 0;
            q = p + off;
            if (memcmp(q, "mluc", 4)) continue; /* 非 mluc 不管 */
            if (size < 16) return 0;
            nrec = uk_dv_exif_be32(q + 8);
            recsize = uk_dv_exif_be32(q + 12);
            if (!nrec || nrec > 16 || recsize < 12 ||
                16 + (uint64_t)nrec * recsize > size) return 0;
            for (r = 0; r < nrec; r++) {
                const uint8_t *rec = q + 16 + r * recsize;
                uint32_t slen = uk_dv_exif_be32(rec + 4);
                uint32_t soff = uk_dv_exif_be32(rec + 8);
                uint32_t k, r2;
                if (rec[0] < 'a' || rec[0] > 'z' ||
                    rec[1] < 'a' || rec[1] > 'z')
                    return 0; /* 语言码小写 */
                if (!((rec[2] >= 'A' && rec[2] <= 'Z' &&
                       rec[3] >= 'A' && rec[3] <= 'Z') ||
                      (!rec[2] && !rec[3])))
                    return 0; /* 国家码大写或双零 */
                for (r2 = 0; r2 < r; r2++) {
                    const uint8_t *o = q + 16 + r2 * recsize;
                    if (!memcmp(o, rec, 4)) return 0; /* 记录重复 */
                }
                if (!slen || slen % 2 ||
                    soff < 16 + nrec * recsize ||
                    (uint64_t)soff + slen > size)
                    return 0; /* 串落记录表/越界 */
                for (k = 0; k < slen; k += 2) {
                    uint32_t u = ((uint32_t)q[soff + k] << 8) |
                                 q[soff + k + 1];
                    if (!u || (u < 0x20 && u != 0x09) ||
                        u == 0x7F)
                        return 0; /* NUL/C0 单元 */
                    if (u >= 0xD800 && u <= 0xDBFF) {
                        uint32_t v;
                        if (k + 4 > slen) return 0;
                        v = ((uint32_t)q[soff + k + 2] << 8) |
                            q[soff + k + 3];
                        if (v < 0xDC00 || v > 0xDFFF)
                            return 0; /* 孤高代理 */
                        k += 2;
                    } else if (u >= 0xDC00 && u <= 0xDFFF)
                        return 0; /* 孤低代理 */
                }
            }
        }
    }
    if (d->camera_exif_strict_jpeg_proc_linkage &&
        d->camera_exif_ext17_set) {
        int32_t proc = d->camera_exif_jpeg_proc;
        uint32_t pred = d->camera_exif_predictor_count;
        uint32_t point = d->camera_exif_point_transform_count;
        if (pred && proc != 14) return 0;
        if (proc == 14 && !pred) return 0;
        if (point && !pred) return 0;
        if (d->camera_exif_jpeg_restart > 0 && proc < 0)
            return 0;
    }
    return 1;
}
/* DEVICE-HAL phase40: ext35 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext35_clear_state(uk_dv *d) {
    d->camera_exif_ext35_set = 0;
    d->camera_exif_strip_count = 0;
    memset(d->camera_exif_strip_len, 0,
           sizeof(d->camera_exif_strip_len));
    memset(d->camera_exif_strip_data, 0,
           sizeof(d->camera_exif_strip_data));
    d->camera_exif_tile_count = 0;
    memset(d->camera_exif_tile_len, 0,
           sizeof(d->camera_exif_tile_len));
    memset(d->camera_exif_tile_data, 0,
           sizeof(d->camera_exif_tile_data));
    d->camera_exif_jpeg_tables_len = 0;
    memset(d->camera_exif_jpeg_tables, 0,
           sizeof(d->camera_exif_jpeg_tables));
    d->camera_exif_jpeg_q_len = 0;
    memset(d->camera_exif_jpeg_q_tables, 0,
           sizeof(d->camera_exif_jpeg_q_tables));
    d->camera_exif_jpeg_dc_len = 0;
    memset(d->camera_exif_jpeg_dc_tables, 0,
           sizeof(d->camera_exif_jpeg_dc_tables));
    d->camera_exif_jpeg_ac_len = 0;
    memset(d->camera_exif_jpeg_ac_tables, 0,
           sizeof(d->camera_exif_jpeg_ac_tables));
    d->camera_exif_ext35_frames = 0;
}
/* DEVICE-HAL phase41: ext36 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext36_clear_state(uk_dv *d) {
    d->camera_exif_ext36_set = 0;
    d->camera_exif_strict_strip_tile_data_geometry = 0;
    d->camera_exif_strict_jpeg_table_structure = 0;
    d->camera_exif_strict_jpeg_table_proc_linkage = 0;
    d->camera_exif_ext36_frames = 0;
    d->camera_exif_ext36_rejected = 0;
}
/* DEVICE-HAL phase41: JPEGTables 缩略表流形校验 */
static int uk_dv_exif_jpeg_tables_stream_ok(const uint8_t *b,
                                            uint32_t len) {
    uint32_t at = 2; int segs = 0;
    if (len < 6 || b[0] != 0xFF || b[1] != 0xD8 ||
        b[len - 2] != 0xFF || b[len - 1] != 0xD9) return 0;
    while (at + 4 <= len - 2) {
        uint32_t seglen;
        if (b[at] != 0xFF ||
            (b[at + 1] != 0xDB && b[at + 1] != 0xC4))
            return 0; /* 只 DQT/DHT 段 */
        seglen = ((uint32_t)b[at + 2] << 8) | b[at + 3];
        if (seglen < 2 || at + 2 + seglen > len - 2)
            return 0; /* 段长越界 */
        at += 2 + seglen; segs++;
    }
    return segs > 0 && at == len - 2;
}
/* DEVICE-HAL phase41: Huffman 表形 (16 计数 + 符号) */
static int uk_dv_exif_huffman_table_ok(const uint8_t *b,
                                       uint32_t len) {
    uint32_t i, sum = 0;
    if (len < 17) return 0;
    for (i = 0; i < 16; i++) sum += b[i];
    return sum > 0 && sum == len - 16;
}
/* DEVICE-HAL phase41: 编码期几何/表结构/表过程校验
 * (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext36_consistent(uk_dv *d, uint32_t w,
                                       uint32_t h) {
    int any_table = d->camera_exif_ext35_set &&
        (d->camera_exif_jpeg_tables_len ||
         d->camera_exif_jpeg_q_len ||
         d->camera_exif_jpeg_dc_len ||
         d->camera_exif_jpeg_ac_len);
    if (d->camera_exif_strict_strip_tile_data_geometry &&
        d->camera_exif_ext35_set) {
        if (d->camera_exif_strip_count &&
            d->camera_exif_tile_count) return 0; /* 条带瓷砖互斥 */
        if (d->camera_exif_strip_count) {
            uint32_t rows = d->camera_exif_ext16_set ?
                d->camera_exif_rows_per_strip : 0;
            if (!rows || d->camera_exif_strip_count !=
                (h + rows - 1) / rows) return 0;
        }
        if (d->camera_exif_tile_count) {
            uint32_t tw = d->camera_exif_ext16_set ?
                d->camera_exif_tile_width : 0;
            uint32_t tl = d->camera_exif_ext16_set ?
                d->camera_exif_tile_length : 0;
            if (!tw || !tl || d->camera_exif_tile_count !=
                ((w + tw - 1) / tw) * ((h + tl - 1) / tl))
                return 0;
        }
    }
    if (d->camera_exif_strict_jpeg_table_structure &&
        d->camera_exif_ext35_set) {
        uint32_t i;
        if (d->camera_exif_jpeg_tables_len &&
            !uk_dv_exif_jpeg_tables_stream_ok(
                d->camera_exif_jpeg_tables,
                d->camera_exif_jpeg_tables_len)) return 0;
        if (d->camera_exif_jpeg_q_len) {
            if (d->camera_exif_jpeg_q_len % 64) return 0;
            for (i = 0; i < d->camera_exif_jpeg_q_len; i++)
                if (!d->camera_exif_jpeg_q_tables[i]) return 0;
        }
        if (d->camera_exif_jpeg_dc_len &&
            !uk_dv_exif_huffman_table_ok(
                d->camera_exif_jpeg_dc_tables,
                d->camera_exif_jpeg_dc_len)) return 0;
        if (d->camera_exif_jpeg_ac_len &&
            !uk_dv_exif_huffman_table_ok(
                d->camera_exif_jpeg_ac_tables,
                d->camera_exif_jpeg_ac_len)) return 0;
    }
    if (d->camera_exif_strict_jpeg_table_proc_linkage &&
        any_table) {
        if (!d->camera_exif_ext17_set ||
            (d->camera_exif_jpeg_proc != 1 &&
             d->camera_exif_jpeg_proc != 14)) return 0;
        if (!!d->camera_exif_jpeg_dc_len !=
            !!d->camera_exif_jpeg_ac_len) return 0;
        if (d->camera_exif_ext10_set &&
            d->camera_exif_compression &&
            d->camera_exif_compression != 6 &&
            d->camera_exif_compression != 7) return 0;
    }
    return 1;
}

/* DEVICE-HAL phase42: ext37 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext37_clear_state(uk_dv *d) {
    d->camera_exif_ext37_set = 0;
    d->camera_exif_strict_jpeg_table_encoder_match = 0;
    d->camera_exif_strict_jpeg_table_presence_complete = 0;
    d->camera_exif_strict_strip_tile_byte_total_match = 0;
    d->camera_exif_ext37_frames = 0;
    d->camera_exif_ext37_rejected = 0;
}
/* DEVICE-HAL phase42: 编码器实际表构造单源 (与
 * uk_dv_jpeg_encode_rgb 的 DQT/DHT 发射同口径: 平坦量化
 * 步长按 quality, DC/AC 定长 Huffman)。DC 表 28B,
 * AC 表 178B (计数 16 + 符号 162)。 */
static void uk_dv_jpeg_encoder_tables(uint32_t quality,
                                      int *luma_step,
                                      int *chroma_step,
                                      uint8_t dc[28],
                                      uint8_t ac[178]) {
    int i, run, size, at;
    int qstep = quality >= 100 ? 1 : (int)(101 - quality) / 2 + 1;
    *luma_step = qstep > 255 ? 255 : qstep;
    *chroma_step = qstep * 2 > 255 ? 255 : qstep * 2;
    memset(dc, 0, 28); dc[3] = 12;
    for (i = 0; i < 12; i++) dc[16 + i] = (uint8_t)i;
    memset(ac, 0, 178); ac[7] = 162; at = 16;
    ac[at++] = 0x00; /* EOB */
    for (run = 0; run < 16; run++)
        for (size = 1; size <= 10; size++)
            ac[at++] = (uint8_t)((run << 4) | size);
    ac[at++] = 0xF0; /* ZRL */
}
/* DEVICE-HAL phase42: JPEGTables 流逐段对拍编码器实际段 */
static int uk_dv_exif_jpeg_tables_encoder_match(
        const uint8_t *b, uint32_t len, int luma, int chroma,
        const uint8_t dc[28], const uint8_t ac[178]) {
    uint32_t at = 2; int segs = 0; uint32_t seen = 0;
    if (!uk_dv_exif_jpeg_tables_stream_ok(b, len)) return 0;
    while (at + 4 <= len - 2) {
        uint32_t seglen = ((uint32_t)b[at + 2] << 8) | b[at + 3];
        const uint8_t *p = b + at + 4; /* id + 表载荷 */
        uint32_t id = p[0], key;
        if (b[at + 1] == 0xDB) { /* DQT */
            int step, i;
            if (seglen != 67 || id > 1) return 0;
            step = id ? chroma : luma;
            for (i = 0; i < 64; i++)
                if (p[1 + i] != (uint8_t)step) return 0;
            key = id; /* 0/1 */
        } else { /* DHT */
            if (id == 0x00 || id == 0x01) {
                if (seglen != 31 || memcmp(p + 1, dc, 28))
                    return 0;
                key = 2 + id;
            } else if (id == 0x10 || id == 0x11) {
                if (seglen != 181 || memcmp(p + 1, ac, 178))
                    return 0;
                key = 4 + (id & 1);
            } else return 0; /* 未知 DHT id */
        }
        if (seen & (1u << key)) return 0; /* 重复段 */
        seen |= 1u << key;
        at += 2 + seglen; segs++;
    }
    return segs > 0 && at == len - 2;
}
/* DEVICE-HAL phase42: 编码期表对拍/完整在场校验
 * (口径见头文件); 返回 1 一致 / 0 违例。字节总数面
 * 编码后对拍不在此。 */
static int uk_dv_exif_ext37_consistent(uk_dv *d) {
    int luma, chroma; uint8_t dc[28], ac[178]; uint32_t i;
    if (d->camera_exif_strict_jpeg_table_presence_complete &&
        (!d->camera_exif_ext35_set ||
         !d->camera_exif_jpeg_tables_len ||
         !d->camera_exif_jpeg_q_len ||
         !d->camera_exif_jpeg_dc_len ||
         !d->camera_exif_jpeg_ac_len)) return 0; /* 四表全在场 */
    if (!d->camera_exif_strict_jpeg_table_encoder_match ||
        !d->camera_exif_ext35_set) return 1;
    uk_dv_jpeg_encoder_tables(d->camera_enc_quality,
                              &luma, &chroma, dc, ac);
    if (d->camera_exif_jpeg_q_len) {
        if (d->camera_exif_jpeg_q_len != 64 &&
            d->camera_exif_jpeg_q_len != 128) return 0;
        for (i = 0; i < 64; i++)
            if (d->camera_exif_jpeg_q_tables[i] != (uint8_t)luma)
                return 0;
        if (d->camera_exif_jpeg_q_len == 128)
            for (i = 0; i < 64; i++)
                if (d->camera_exif_jpeg_q_tables[64 + i] !=
                    (uint8_t)chroma) return 0;
    }
    if (d->camera_exif_jpeg_dc_len &&
        (d->camera_exif_jpeg_dc_len != 28 ||
         memcmp(d->camera_exif_jpeg_dc_tables, dc, 28)))
        return 0; /* DC 全表逐字节 */
    if (d->camera_exif_jpeg_ac_len &&
        (d->camera_exif_jpeg_ac_len < 17 ||
         d->camera_exif_jpeg_ac_len > 128 ||
         memcmp(d->camera_exif_jpeg_ac_tables, ac,
                d->camera_exif_jpeg_ac_len)))
        return 0; /* AC 精确前缀 (上限 128 < 全表 178) */
    if (d->camera_exif_jpeg_tables_len &&
        !uk_dv_exif_jpeg_tables_encoder_match(
            d->camera_exif_jpeg_tables,
            d->camera_exif_jpeg_tables_len,
            luma, chroma, dc, ac)) return 0;
    return 1;
}
/* DEVICE-HAL phase42: 熵扫描数据长 (SOS 段后至 EOI 前);
 * 逐段跳过 APPn/DQT/SOF/DHT, 不在扫描数据内找标记。
 * 返回 -1 形坏。 */
static int uk_dv_jpeg_scan_len(const uint8_t *b, int n) {
    int at = 2;
    if (n < 4 || b[0] != 0xFF || b[1] != 0xD8 ||
        b[n - 2] != 0xFF || b[n - 1] != 0xD9) return -1;
    while (at + 4 <= n - 2) {
        int seglen;
        if (b[at] != 0xFF) return -1;
        seglen = ((int)b[at + 2] << 8) | b[at + 3];
        if (seglen < 2 || at + 2 + seglen > n - 2) return -1;
        if (b[at + 1] == 0xDA) /* SOS */
            return n - 2 - (at + 2 + seglen);
        at += 2 + seglen;
    }
    return -1;
}
/* DEVICE-HAL phase43: ext38 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext38_clear_state(uk_dv *d) {
    d->camera_exif_ext38_set = 0;
    d->camera_exif_strict_strip_tile_content_match = 0;
    d->camera_exif_strict_jpeg_ac_full_table_stream = 0;
    d->camera_exif_strict_jpeg_stream_huffman_pair_complete = 0;
    d->camera_exif_ext38_frames = 0;
    d->camera_exif_ext38_rejected = 0;
}
/* DEVICE-HAL phase43: 编码期 AC 全表流/Huffman 对完整/
 * 内容在场校验 (口径见头文件); 返回 1 一致 / 0 违例。
 * 内容逐字节面编码后对拍不在此。 */
static int uk_dv_exif_ext38_consistent(uk_dv *d) {
    int luma, chroma, has_dc = 0, has_ac = 0;
    uint8_t dc[28], ac[178];
    const uint8_t *b; uint32_t len, at;
    if (d->camera_exif_strict_strip_tile_content_match &&
        (!d->camera_exif_ext35_set ||
         (!d->camera_exif_strip_count &&
          !d->camera_exif_tile_count)))
        return 0; /* 内容面要求条带/瓷砖数据在场 */
    if (!d->camera_exif_strict_jpeg_ac_full_table_stream &&
        !d->camera_exif_strict_jpeg_stream_huffman_pair_complete)
        return 1;
    if (!d->camera_exif_ext35_set ||
        !d->camera_exif_jpeg_tables_len) return 0; /* 流须在场 */
    uk_dv_jpeg_encoder_tables(d->camera_enc_quality,
                              &luma, &chroma, dc, ac);
    b = d->camera_exif_jpeg_tables;
    len = d->camera_exif_jpeg_tables_len;
    if (!uk_dv_exif_jpeg_tables_encoder_match(b, len, luma,
                                              chroma, dc, ac))
        return 0; /* 流逐段对拍 (含 AC 全表 178B) */
    at = 2;
    while (at + 4 <= len - 2) {
        uint32_t seglen = ((uint32_t)b[at + 2] << 8) | b[at + 3];
        if (b[at + 1] == 0xC4) { /* DHT */
            uint32_t id = b[at + 4];
            if (id == 0x00 || id == 0x01) has_dc = 1;
            if (id == 0x10 || id == 0x11) {
                has_ac = 1;
                /* 声明 AC 前缀须与流内全表同前缀 */
                if (d->camera_exif_jpeg_ac_len &&
                    (d->camera_exif_jpeg_ac_len > 178 ||
                     memcmp(d->camera_exif_jpeg_ac_tables,
                            b + at + 5,
                            d->camera_exif_jpeg_ac_len)))
                    return 0;
            }
        }
        at += 2 + seglen;
    }
    if (d->camera_exif_strict_jpeg_ac_full_table_stream &&
        !has_ac) return 0; /* AC 全表段须在场 */
    if (d->camera_exif_strict_jpeg_stream_huffman_pair_complete &&
        (!has_dc || !has_ac)) return 0; /* DC+AC 对须完整 */
    return 1;
}
/* DEVICE-HAL phase44: ext39 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext39_clear_state(uk_dv *d) {
    d->camera_exif_ext39_set = 0;
    d->camera_exif_big_strip_count = 0;
    memset(d->camera_exif_big_strip_len, 0,
           sizeof(d->camera_exif_big_strip_len));
    memset(d->camera_exif_big_strip_data, 0,
           sizeof(d->camera_exif_big_strip_data));
    d->camera_exif_big_tile_count = 0;
    memset(d->camera_exif_big_tile_len, 0,
           sizeof(d->camera_exif_big_tile_len));
    memset(d->camera_exif_big_tile_data, 0,
           sizeof(d->camera_exif_big_tile_data));
    d->camera_exif_big_jpeg_tables_len = 0;
    memset(d->camera_exif_big_jpeg_tables, 0,
           sizeof(d->camera_exif_big_jpeg_tables));
    d->camera_exif_big_jpeg_q_len = 0;
    memset(d->camera_exif_big_jpeg_q_tables, 0,
           sizeof(d->camera_exif_big_jpeg_q_tables));
    d->camera_exif_big_jpeg_dc_len = 0;
    memset(d->camera_exif_big_jpeg_dc_tables, 0,
           sizeof(d->camera_exif_big_jpeg_dc_tables));
    d->camera_exif_big_jpeg_ac_len = 0;
    memset(d->camera_exif_big_jpeg_ac_tables, 0,
           sizeof(d->camera_exif_big_jpeg_ac_tables));
    d->camera_exif_strict_six_segment_stream_complete = 0;
    d->camera_exif_strict_ac_full_table_direct = 0;
    d->camera_exif_strict_large_content_match = 0;
    d->camera_exif_ext39_frames = 0;
    d->camera_exif_ext39_rejected = 0;
}
/* DEVICE-HAL phase44: 编码期六段完整/AC全表直声明/内容
 * 在场校验 (口径见头文件); 返回 1 一致 / 0 违例。内容
 * 逐字节面编码后对拍不在此。 */
static int uk_dv_exif_ext39_consistent(uk_dv *d) {
    int luma, chroma; uint8_t dc[28], ac[178];
    if (d->camera_exif_ext35_set) return 0; /* 与 ext35 互斥 */
    if (d->camera_exif_strict_large_content_match &&
        !d->camera_exif_big_strip_count &&
        !d->camera_exif_big_tile_count)
        return 0; /* 内容面要求条带/瓷砖数据在场 */
    if (!d->camera_exif_strict_six_segment_stream_complete &&
        !d->camera_exif_strict_ac_full_table_direct)
        return 1;
    uk_dv_jpeg_encoder_tables(d->camera_enc_quality,
                              &luma, &chroma, dc, ac);
    if (d->camera_exif_strict_ac_full_table_direct &&
        (d->camera_exif_big_jpeg_ac_len != 178 ||
         memcmp(d->camera_exif_big_jpeg_ac_tables, ac, 178)))
        return 0; /* AC 178B 全表直声明逐字节 */
    if (d->camera_exif_strict_six_segment_stream_complete) {
        const uint8_t *b = d->camera_exif_big_jpeg_tables;
        uint32_t len = d->camera_exif_big_jpeg_tables_len;
        uint32_t at = 2, seen = 0;
        if (!len || !uk_dv_exif_jpeg_tables_encoder_match(
                b, len, luma, chroma, dc, ac))
            return 0; /* 流逐段对拍 (含六段各自全表) */
        while (at + 4 <= len - 2) {
            uint32_t seglen =
                ((uint32_t)b[at + 2] << 8) | b[at + 3];
            uint32_t id = b[at + 4], key;
            if (b[at + 1] == 0xDB) key = id; /* DQT 0/1 */
            else if (id == 0x00 || id == 0x01) key = 2 + id;
            else key = 4 + (id & 1); /* DHT AC 0x10/0x11 */
            seen |= 1u << key;
            at += 2 + seglen;
        }
        if (seen != 0x3Fu) return 0; /* 六段须全在场 */
    }
    return 1;
}
/* DEVICE-HAL phase45: ext40 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext40_clear_state(uk_dv *d) {
    d->camera_exif_ext40_set = 0;
    d->camera_exif_strict_jis_x0212_present = 0;
    d->camera_exif_strict_ext39_tile_content_match = 0;
    d->camera_exif_strict_ext39_mixed_content_match = 0;
    d->camera_exif_ext40_frames = 0;
    d->camera_exif_ext40_rejected = 0;
}
/* DEVICE-HAL phase45: JIS 字节含非空 ESC$(D X 0212 段
 * (段内双字节成对且以 ESC(B/J 收尾才计在场) */
static int uk_dv_exif_jis_x0212_present(const uint8_t *b,
                                        uint32_t len) {
    uint32_t i = 0; int x0212 = 0, pairs = 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (i + 3 < len && b[i + 1] == '$' &&
                b[i + 2] == '(' && b[i + 3] == 'D') {
                x0212 = 1; pairs = 0; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       (b[i + 2] == 'B' || b[i + 2] == 'J')) {
                if (x0212 && pairs) return 1;
                x0212 = 0; i += 3;
            } else if (i + 2 < len && b[i + 1] == '$' &&
                       (b[i + 2] == 'B' || b[i + 2] == '@')) {
                x0212 = 0; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                x0212 = 0; i += 3; /* DEVICE-HAL phase46 半角段跳过 */
            } else return 0;
        } else if (x0212) {
            if (i + 1 >= len || b[i] < 0x21 || b[i] > 0x7E ||
                b[i + 1] < 0x21 || b[i + 1] > 0x7E)
                return 0;
            pairs++; i += 2;
        } else i++;
    }
    return 0; /* 未回 ASCII 态不计在场 */
}
/* DEVICE-HAL phase45: 编码期 X0212 在场/瓷砖独占/混合
 * 在场校验 (口径见头文件); 返回 1 一致 / 0 违例。内容
 * 逐字节面编码后对拍不在此。 */
static int uk_dv_exif_ext40_consistent(uk_dv *d) {
    if (d->camera_exif_strict_jis_x0212_present &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_x0212_present(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0; /* X 0212 非空段须在场 */
    if (d->camera_exif_strict_ext39_tile_content_match &&
        (!d->camera_exif_ext39_set ||
         !d->camera_exif_big_tile_count ||
         d->camera_exif_big_strip_count))
        return 0; /* 瓷砖独占数据须在场 */
    if (d->camera_exif_strict_ext39_mixed_content_match &&
        (!d->camera_exif_ext39_set ||
         !d->camera_exif_big_strip_count ||
         !d->camera_exif_big_tile_count))
        return 0; /* 条带+瓷砖混合数据须同在场 */
    return 1;
}
/* DEVICE-HAL phase46: ext41 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext41_clear_state(uk_dv *d) {
    d->camera_exif_ext41_set = 0;
    d->camera_exif_strict_jis_halfwidth_katakana_present = 0;
    d->camera_exif_strict_jis_x0212_halfwidth_coexist = 0;
    d->camera_exif_strict_ext39_strip_content_match = 0;
    d->camera_exif_ext41_frames = 0;
    d->camera_exif_ext41_rejected = 0;
}
/* DEVICE-HAL phase46: JIS 字节含非空 ESC(I 半角片假名段
 * (段内单字节 0x21..0x5F 且以 ESC(B/J 收尾才计在场) */
static int uk_dv_exif_jis_halfwidth_present(const uint8_t *b,
                                            uint32_t len) {
    uint32_t i = 0; int kata = 0, bytes = 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (i + 2 < len && b[i + 1] == '(' && b[i + 2] == 'I') {
                kata = 1; bytes = 0; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       (b[i + 2] == 'B' || b[i + 2] == 'J')) {
                if (kata && bytes) return 1;
                kata = 0; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                kata = 0; i += 4;
            } else if (i + 2 < len && b[i + 1] == '$' &&
                       (b[i + 2] == 'B' || b[i + 2] == '@')) {
                kata = 0; i += 3;
            } else return 0;
        } else if (kata) {
            if (b[i] < 0x21 || b[i] > 0x5F) return 0;
            bytes++; i++;
        } else i++;
    }
    return 0; /* 未回 ASCII 态不计在场 */
}
/* DEVICE-HAL phase46: 编码期半角片假名在场/X0212 共存/
 * 条带独占在场校验 (口径见头文件); 返回 1 一致 / 0 违例。
 * 内容逐字节面编码后对拍不在此。 */
static int uk_dv_exif_ext41_consistent(uk_dv *d) {
    if (d->camera_exif_strict_jis_halfwidth_katakana_present &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_present(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0; /* 半角片假名非空段须在场 */
    if (d->camera_exif_strict_jis_x0212_halfwidth_coexist &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_x0212_present(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len) ||
         !uk_dv_exif_jis_halfwidth_present(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0; /* X 0212 与半角片假名非空段须共存 */
    if (d->camera_exif_strict_ext39_strip_content_match &&
        (!d->camera_exif_ext39_set ||
         !d->camera_exif_big_strip_count ||
         d->camera_exif_big_tile_count))
        return 0; /* 条带独占数据须在场 */
    return 1;
}
/* DEVICE-HAL phase47: ext42 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext42_clear_state(uk_dv *d) {
    d->camera_exif_ext42_set = 0;
    d->camera_exif_strict_jis_roman_present = 0;
    d->camera_exif_strict_jis_roman_yen_overline = 0;
    d->camera_exif_strict_jis_x0212_allocated_rows = 0;
    d->camera_exif_ext42_frames = 0;
    d->camera_exif_ext42_rejected = 0;
}
/* DEVICE-HAL phase47: JIS 字节罗马字段扫描 (非空 ESC(J 段
 * 在场置 *present, 段内含 0x5C/0x7E 置 *yen_overline; 段以
 * 下一转义或串尾收尾均计, 空段不计) */
static void uk_dv_exif_jis_roman_scan(const uint8_t *b,
                                      uint32_t len,
                                      int *present,
                                      int *yen_overline) {
    uint32_t i = 0; int roman = 0, bytes = 0;
    *present = 0; *yen_overline = 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (roman && bytes) *present = 1;
            roman = 0; bytes = 0;
            if (i + 2 < len && b[i + 1] == '(' && b[i + 2] == 'J') {
                roman = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       (b[i + 2] == 'B' || b[i + 2] == 'I')) {
                i += 3;
            } else if (i + 2 < len && b[i + 1] == '$' &&
                       (b[i + 2] == 'B' || b[i + 2] == '@')) {
                i += 3;
            } else return;
        } else if (roman) {
            if (b[i] == 0x5C || b[i] == 0x7E) *yen_overline = 1;
            bytes++; i++;
        } else i++;
    }
    if (roman && bytes) *present = 1; /* 罗马字态收尾 */
}
/* DEVICE-HAL phase47: JIS X 0212 段在场且每对区均已分配
 * (ku=首字节-0x20 属 {2,6,7,9,10,11,16..77}) */
static int uk_dv_exif_jis_x0212_allocated_rows(const uint8_t *b,
                                               uint32_t len) {
    uint32_t i = 0; int x0212 = 0, pairs = 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (i + 3 < len && b[i + 1] == '$' &&
                b[i + 2] == '(' && b[i + 3] == 'D') {
                x0212 = 1; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       (b[i + 2] == 'B' || b[i + 2] == 'J' ||
                        b[i + 2] == 'I')) {
                x0212 = 0; i += 3;
            } else if (i + 2 < len && b[i + 1] == '$' &&
                       (b[i + 2] == 'B' || b[i + 2] == '@')) {
                x0212 = 0; i += 3;
            } else return 0;
        } else if (x0212) {
            uint32_t ku;
            if (i + 1 >= len || b[i] < 0x21 || b[i] > 0x7E ||
                b[i + 1] < 0x21 || b[i + 1] > 0x7E)
                return 0;
            ku = (uint32_t)b[i] - 0x20;
            if (!(ku == 2 || ku == 6 || ku == 7 || ku == 9 ||
                  ku == 10 || ku == 11 ||
                  (ku >= 16 && ku <= 77)))
                return 0; /* 未分配区 */
            pairs++; i += 2;
        } else i++;
    }
    return pairs > 0;
}
/* DEVICE-HAL phase47: 编码期罗马字在场/日元上划线/X0212
 * 已分配行校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext42_consistent(uk_dv *d) {
    int present = 0, yen = 0, jis;
    jis = d->camera_exif_ext11_set &&
          d->camera_exif_user_comment_charset ==
              UK_DV_EXIF_UC_JIS;
    if (jis)
        uk_dv_exif_jis_roman_scan(
            d->camera_exif_user_comment_bytes,
            d->camera_exif_user_comment_len, &present, &yen);
    if (d->camera_exif_strict_jis_roman_present &&
        (!jis || !present))
        return 0; /* 罗马字非空段须在场 */
    if (d->camera_exif_strict_jis_roman_yen_overline &&
        (!jis || !present || !yen))
        return 0; /* 罗马字段内日元/上划线须在场 */
    if (d->camera_exif_strict_jis_x0212_allocated_rows &&
        (!jis || !uk_dv_exif_jis_x0212_allocated_rows(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0; /* X 0212 段每对区须已分配 */
    return 1;
}
/* DEVICE-HAL phase48: ext43 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext43_clear_state(uk_dv *d) {
    d->camera_exif_ext43_set = 0;
    d->camera_exif_strict_jis_roman_halfwidth_coexist = 0;
    d->camera_exif_strict_jis_x0212_allocated_points = 0;
    d->camera_exif_strict_icc_header_tail = 0;
    d->camera_exif_ext43_frames = 0;
    d->camera_exif_ext43_rejected = 0;
}
/* DEVICE-HAL phase48: JIS X 0212 位级已分配判定 (ku/ten
 * 1..94; 宿主 iso2022_jp_2 全区位解码探针实测分配点集) */
static int uk_dv_exif_jis_x0212_point_allocated(uint32_t ku,
                                                uint32_t ten) {
    switch (ku) {
    case 2:
        return (ten >= 15 && ten <= 25) ||
               (ten >= 34 && ten <= 36) ||
               (ten >= 75 && ten <= 81);
    case 6:
        return (ten >= 65 && ten <= 69) || ten == 71 ||
               (ten >= 73 && ten <= 74) || ten == 76 ||
               (ten >= 81 && ten <= 92);
    case 7:
        return (ten >= 34 && ten <= 46) ||
               (ten >= 82 && ten <= 94);
    case 9:
        return ten <= 2 || ten == 4 || ten == 6 ||
               (ten >= 8 && ten <= 9) ||
               (ten >= 11 && ten <= 13) ||
               (ten >= 15 && ten <= 16) ||
               (ten >= 33 && ten <= 48);
    case 10:
        return ten <= 24 || (ten >= 26 && ten <= 87);
    case 11:
        return ten <= 27 || (ten >= 29 && ten <= 35) ||
               (ten >= 37 && ten <= 87);
    case 77:
        return ten <= 67;
    default:
        return ku >= 16 && ku <= 76;
    }
}
/* DEVICE-HAL phase48: JIS X 0212 段在场且每对位均已分配 */
static int uk_dv_exif_jis_x0212_allocated_points(const uint8_t *b,
                                                 uint32_t len) {
    uint32_t i = 0; int x0212 = 0, pairs = 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (i + 3 < len && b[i + 1] == '$' &&
                b[i + 2] == '(' && b[i + 3] == 'D') {
                x0212 = 1; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       (b[i + 2] == 'B' || b[i + 2] == 'J' ||
                        b[i + 2] == 'I')) {
                x0212 = 0; i += 3;
            } else if (i + 2 < len && b[i + 1] == '$' &&
                       (b[i + 2] == 'B' || b[i + 2] == '@')) {
                x0212 = 0; i += 3;
            } else return 0;
        } else if (x0212) {
            if (i + 1 >= len || b[i] < 0x21 || b[i] > 0x7E ||
                b[i + 1] < 0x21 || b[i + 1] > 0x7E)
                return 0;
            if (!uk_dv_exif_jis_x0212_point_allocated(
                    (uint32_t)b[i] - 0x20,
                    (uint32_t)b[i + 1] - 0x20))
                return 0; /* 未分配位 */
            pairs++; i += 2;
        } else i++;
    }
    return pairs > 0;
}
/* DEVICE-HAL phase48: ICC 头尾域 64..127 语义 (intent/
 * illuminant/creator/reserved, 口径见头文件) */
static int uk_dv_exif_icc_header_tail_ok(uk_dv *d) {
    const uint8_t *p; uint32_t len, intent; int32_t x, y, z; int i;
    if (!d->camera_exif_ext13_set ||
        d->camera_exif_intercolor_profile_len < 128)
        return 0; /* 须在场且容纳真 ICC 头 */
    p = d->camera_exif_intercolor_profile;
    len = d->camera_exif_intercolor_profile_len;
    (void)len;
    intent = ((uint32_t)p[64] << 24) | ((uint32_t)p[65] << 16) |
             ((uint32_t)p[66] << 8) | p[67];
    if (intent > 3) return 0; /* rendering intent 0..3 */
    x = (int32_t)(((uint32_t)p[68] << 24) |
                  ((uint32_t)p[69] << 16) |
                  ((uint32_t)p[70] << 8) | p[71]);
    y = (int32_t)(((uint32_t)p[72] << 24) |
                  ((uint32_t)p[73] << 16) |
                  ((uint32_t)p[74] << 8) | p[75]);
    z = (int32_t)(((uint32_t)p[76] << 24) |
                  ((uint32_t)p[77] << 16) |
                  ((uint32_t)p[78] << 8) | p[79]);
    if (x < 0 || z < 0 || y <= 0 || y > (2 << 16))
        return 0; /* illuminant XYZ s15Fixed16 */
    for (i = 80; i < 84; i++)
        if (p[i] && (p[i] < 0x20 || p[i] > 0x7E))
            return 0; /* creator 零或可打印 */
    for (i = 100; i < 128; i++)
        if (p[i]) return 0; /* reserved 须零 */
    return 1;
}
/* DEVICE-HAL phase48: 编码期罗马字半角共存/X0212位级/
 * ICC头尾校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext43_consistent(uk_dv *d) {
    int present = 0, yen = 0, jis;
    jis = d->camera_exif_ext11_set &&
          d->camera_exif_user_comment_charset ==
              UK_DV_EXIF_UC_JIS;
    if (jis)
        uk_dv_exif_jis_roman_scan(
            d->camera_exif_user_comment_bytes,
            d->camera_exif_user_comment_len, &present, &yen);
    if (d->camera_exif_strict_jis_roman_halfwidth_coexist &&
        (!jis || !present ||
         !uk_dv_exif_jis_halfwidth_present(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0; /* 罗马字与半角片假名非空段须共存 */
    if (d->camera_exif_strict_jis_x0212_allocated_points &&
        (!jis || !uk_dv_exif_jis_x0212_allocated_points(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0; /* X 0212 段每对位须已分配 */
    if (d->camera_exif_strict_icc_header_tail &&
        !uk_dv_exif_icc_header_tail_ok(d))
        return 0; /* ICC 头尾域须成立 */
    return 1;
}
/* DEVICE-HAL phase49: ext44 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext44_clear_state(uk_dv *d) {
    d->camera_exif_ext44_set = 0;
    d->camera_exif_strict_makernote_private_semantics = 0;
    d->camera_exif_strict_icc_chad_a2b_b2a = 0;
    d->camera_exif_strict_jis_four_state_coexist = 0;
    d->camera_exif_ext44_frames = 0;
    d->camera_exif_ext44_rejected = 0;
}
/* DEVICE-HAL phase49: MakerNote 私有 tag 已知子集登记
 * (tag/type/计数形; maxc=0 不限, ASCII 型另查可打印 NUL) */
struct uk_dv_maker_spec { uint16_t tag; uint8_t type;
                          uint32_t minc, maxc; };
static const struct uk_dv_maker_spec uk_dv_maker_canon[] = {
    {0x0001,7,1,0},{0x0004,7,1,0},{0x0006,2,2,0},
    {0x0007,2,2,0},{0x0008,4,1,1},{0x0009,2,2,0},
    {0x000c,4,1,1},{0x0010,4,1,1},{0x0012,7,1,0},
    {0x0095,2,2,0},{0x0096,2,2,0} };
static const struct uk_dv_maker_spec uk_dv_maker_nikon[] = {
    {0x0001,7,4,4},{0x0002,3,2,2},{0x0003,2,2,0},
    {0x0004,2,2,0},{0x0005,2,2,0},{0x0006,2,2,0},
    {0x0007,2,2,0},{0x0008,2,2,0},{0x0009,2,2,0},
    {0x0011,7,1,0} };
static const struct uk_dv_maker_spec uk_dv_maker_fuji[] = {
    {0x1000,2,2,0},{0x1001,3,1,1},{0x1002,3,1,1},
    {0x1003,3,1,1},{0x1004,3,1,1},{0x1010,3,1,1},
    {0x1011,10,1,1},{0x1020,3,1,1},{0x1021,3,1,1},
    {0x1030,3,1,1},{0x1031,3,1,1} };
static const struct uk_dv_maker_spec uk_dv_maker_olympus[] = {
    {0x0201,3,1,1},{0x0202,3,1,1},{0x0203,3,1,1},
    {0x0204,5,1,1},{0x0207,2,2,0},{0x0209,2,2,0} };
static const struct uk_dv_maker_spec uk_dv_maker_sony[] = {
    {0x0102,3,1,1},{0x0104,10,1,1},{0x0105,3,1,1},
    {0x0114,7,1,0},{0x0115,7,1,0} };
static const struct uk_dv_maker_spec uk_dv_maker_panasonic[] = {
    {0x0001,3,1,1},{0x0002,7,4,4},{0x0003,3,1,1},
    {0x0007,3,1,1},{0x000f,3,1,1},{0x001a,3,1,1},
    {0x001c,3,1,1},{0x001f,3,1,1},{0x0028,4,1,1},
    {0x002a,4,1,1} };
static const struct uk_dv_maker_spec uk_dv_maker_pentax[] = {
    {0x0005,4,1,1},{0x0008,3,1,1},{0x0009,3,1,1},
    {0x000a,3,1,1},{0x000b,3,1,1},{0x000c,3,1,1} };
/* DEVICE-HAL phase49: MakerNote 私有语义 (厂商定位同
 * ext33/34, 表结构先经 vendor_table_ok, 再逐条查子集) */
static int uk_dv_exif_makernote_private_ok(uk_dv *d, int composite) {
    static const uint8_t tsize[13] = {
        0,1,1,2,4,8,1,1,2,4,8,4,8};
    const uint8_t *b; uint32_t len, base = 0, limit, table = 0;
    const struct uk_dv_maker_spec *spec = NULL;
    uint32_t nspec = 0; int le = 1, chain, vendor = -1;
    int seen_undefined = 0, seen_composite = 0; /* phase50/51 */
    int seen_canon_settings = 0; /* DEVICE-HAL phase52 */
    int seen_canon_shot_af = 0; /* DEVICE-HAL phase53 */
    int seen_canon_shot = 0, seen_canon_af = 0; /* phase54 */
    int seen_sony_nikon = 0; /* DEVICE-HAL phase55 */
    int seen_other_named = 0; /* DEVICE-HAL phase56 */
    uint16_t seen_named_tags[16]; int n_named_tags = 0;
    int distinct_named = 0; /* DEVICE-HAL phase57 */
    uint32_t last_named_tag = 0; /* DEVICE-HAL phase58 升序账 */
    uint32_t last_named_val = 0; int have_named_val = 0; /* phase59 值序账 */
    uint32_t named_step = 0; int have_named_step = 0; /* DEVICE-HAL phase61 步长账 */
    uint32_t canon_vec[3][7]; int canon_vec_seen[3] = {0, 0, 0};
    /* DEVICE-HAL phase69 Canon 三复合词向量账 */
    struct { const char *hdr; uint32_t hlen;
             const struct uk_dv_maker_spec *spec;
             uint32_t nspec; } vendors[] = {
        {"Canon\0", 6, uk_dv_maker_canon,
         sizeof(uk_dv_maker_canon) / sizeof(uk_dv_maker_canon[0])},
        {"OLYMP\0", 6, uk_dv_maker_olympus,
         sizeof(uk_dv_maker_olympus) /
         sizeof(uk_dv_maker_olympus[0])},
        {"OM SYSTEM\0", 10, uk_dv_maker_olympus,
         sizeof(uk_dv_maker_olympus) /
         sizeof(uk_dv_maker_olympus[0])},
        {"SONY DSC \0", 10, uk_dv_maker_sony,
         sizeof(uk_dv_maker_sony) / sizeof(uk_dv_maker_sony[0])},
        {"Panasonic\0", 10, uk_dv_maker_panasonic,
         sizeof(uk_dv_maker_panasonic) /
         sizeof(uk_dv_maker_panasonic[0])},
        {"PENTAX \0", 8, uk_dv_maker_pentax,
         sizeof(uk_dv_maker_pentax) /
         sizeof(uk_dv_maker_pentax[0])},
        {"AOC\0", 4, uk_dv_maker_pentax,
         sizeof(uk_dv_maker_pentax) /
         sizeof(uk_dv_maker_pentax[0])} };
    size_t vi;
    if (!d->camera_exif_ext8_set || !d->camera_exif_maker_note_len)
        return 0; /* MakerNote 须在场 */
    b = d->camera_exif_maker_note;
    len = d->camera_exif_maker_note_len;
    limit = len;
    for (vi = 0; vi < sizeof(vendors) / sizeof(vendors[0]); vi++) {
        uint32_t hl = vendors[vi].hlen;
        if (len < hl + 2 || memcmp(b, vendors[vi].hdr, hl))
            continue;
        spec = vendors[vi].spec; nspec = vendors[vi].nspec;
        vendor = (int)vi; table = hl; break;
    }
    if (!spec && len >= 18 && !memcmp(b, "Nikon\0", 6)) {
        const uint8_t *t = b + 10; uint32_t tl = len - 10, ifd;
        if (tl < 8) return 0;
        if (!memcmp(t, "II*\0", 4)) le = 1;
        else if (!memcmp(t, "MM\0*", 4)) le = 0;
        else return 0;
        ifd = le ? (uint32_t)t[4] | ((uint32_t)t[5] << 8) |
              ((uint32_t)t[6] << 16) | ((uint32_t)t[7] << 24)
            : uk_dv_exif_be32(t + 4);
        if (ifd < 8) return 0;
        vendor = 7; spec = uk_dv_maker_nikon;
        nspec = sizeof(uk_dv_maker_nikon) /
                sizeof(uk_dv_maker_nikon[0]);
        base = 10; limit = tl; table = ifd;
    }
    if (!spec && len >= 16 && !memcmp(b, "FUJIFILM", 8)) {
        uint32_t ifd = (uint32_t)b[12] | ((uint32_t)b[13] << 8) |
            ((uint32_t)b[14] << 16) | ((uint32_t)b[15] << 24);
        if (ifd < 12) return 0;
        vendor = 8; spec = uk_dv_maker_fuji;
        nspec = sizeof(uk_dv_maker_fuji) /
                sizeof(uk_dv_maker_fuji[0]);
        table = ifd;
    }
    if (!spec) return 0; /* 无已知厂商头形 */
    if (!uk_dv_exif_vendor_table_ok(b, base, limit, table, le))
        return 0; /* 条目表结构先成立 */
    for (chain = 0; table && chain < 4; chain++) {
        uint32_t count, i;
        count = le ? (uint32_t)b[base + table] |
                     ((uint32_t)b[base + table + 1] << 8)
                   : ((uint32_t)b[base + table] << 8) |
                     b[base + table + 1];
        for (i = 0; i < count; i++) {
            const uint8_t *e = b + base + table + 2 + i * 12;
            uint32_t tag = le ? (uint32_t)e[0] |
                                 ((uint32_t)e[1] << 8)
                               : ((uint32_t)e[0] << 8) | e[1];
            uint32_t type = le ? (uint32_t)e[2] |
                                  ((uint32_t)e[3] << 8)
                                : ((uint32_t)e[2] << 8) | e[3];
            uint32_t cnt = le ? (uint32_t)e[4] |
                                 ((uint32_t)e[5] << 8) |
                                 ((uint32_t)e[6] << 16) |
                                 ((uint32_t)e[7] << 24)
                               : uk_dv_exif_be32(e + 4);
            const struct uk_dv_maker_spec *sp = NULL;
            uint32_t k;
            for (k = 0; k < nspec; k++)
                if (spec[k].tag == tag) { sp = &spec[k]; break; }
            if (!sp) return 0; /* 未知私有 tag */
            if (type != sp->type || cnt < sp->minc ||
                (sp->maxc && cnt > sp->maxc))
                return 0; /* 类型/计数形不合登记 */
            if (type == 2) { /* ASCII 可打印 NUL 终止 */
                const uint8_t *v; uint64_t total = cnt;
                if (total <= 4) v = e + 8;
                else {
                    uint32_t voff = le ?
                        (uint32_t)e[8] | ((uint32_t)e[9] << 8) |
                        ((uint32_t)e[10] << 16) |
                        ((uint32_t)e[11] << 24)
                      : uk_dv_exif_be32(e + 8);
                    v = b + base + voff;
                }
                if (v[cnt - 1]) return 0; /* 须 NUL 终止 */
                for (k = 0; k < cnt && v[k]; k++)
                    if (v[k] < 0x20 || v[k] > 0x7E)
                        return 0; /* 控制字节 */
                for (; k < cnt; k++)
                    if (v[k]) return 0; /* NUL 后非填充 */
            }
            if ((composite == 7 || composite == 8 ||
                 composite == 9 || composite == 10 ||
                 composite == 11 || composite == 12 ||
                 composite == 13 || composite == 14 ||
                         composite == 15 ||
                         composite == 16 || composite == 17) &&
                type == 3 && cnt == 1) {
                /* DEVICE-HAL phase56: 其余厂商命名字段值集
                 * (登记子集; 非命名字段不计不拒) */
                uint32_t val = le ? (uint32_t)e[8] |
                                     ((uint32_t)e[9] << 8)
                                   : ((uint32_t)e[8] << 8) | e[9];
                int named = 0; uint32_t lim = 0;
                if (vendor == 8) { /* Fujifilm */
                    if (tag == 0x1003) { named = 1; lim = 8; }
                    else if (tag == 0x1030 || tag == 0x1031) {
                        named = 1; lim = 3;
                    } else if (tag == 0x1001 || tag == 0x1002 ||
                               tag == 0x1004 || tag == 0x1010 ||
                               tag == 0x1020) {
                        named = 1; lim = 4;
                    }
                } else if (vendor == 1 || vendor == 2) {
                    if (tag == 0x0201 || tag == 0x0202) {
                        named = 1; lim = 4;
                    } else if (tag == 0x0203) {
                        named = 1; lim = 3;
                    }
                } else if (vendor == 4) { /* Panasonic */
                    if (tag == 0x0007 || tag == 0x001c ||
                        tag == 0x001f) { named = 1; lim = 3; }
                    else if (tag == 0x0001 || tag == 0x0003 ||
                             tag == 0x000f || tag == 0x001a) {
                        named = 1; lim = 4;
                    }
                } else if (vendor == 5 || vendor == 6) {
                    if (tag == 0x000a || tag == 0x000b) {
                        named = 1; lim = 3;
                    } else if (tag == 0x0008 || tag == 0x0009 ||
                               tag == 0x000c) {
                        named = 1; lim = 4;
                    }
                }
                if (named) {
                    int dup = 0, ti;
                    if (val > lim) return 0; /* 命名值集外 */
                    seen_other_named++;
                    for (ti = 0; ti < n_named_tags; ti++)
                        if (seen_named_tags[ti] == tag) dup = 1;
                    if ((composite == 8 || composite == 9 ||
                         composite == 10 || composite == 11 ||
                         composite == 12 || composite == 13 ||
                         composite == 14 || composite == 15 ||
                         composite == 16 || composite == 17) &&
                        dup)
                        return 0; /* phase57 命名字段重复 */
                    if ((composite == 9 || composite == 10 ||
                         composite == 11 || composite == 12 ||
                         composite == 13 || composite == 14 ||
                         composite == 15 || composite == 16 || composite == 17) &&
                        tag <= last_named_tag)
                        return 0; /* phase58 命名字段 tag 非升序 */
                    last_named_tag = tag;
                    if (have_named_val &&
                        ((composite == 10 &&
                          val < last_named_val) ||
                         ((composite == 11 || composite == 12 ||
                           composite == 13 || composite == 14 ||
                         composite == 15 || composite == 16 || composite == 17) &&
                          val <= last_named_val)))
                        return 0; /* phase59 值回退/phase60 等值 */
                    if ((composite == 12 || composite == 13 ||
                         composite == 14 || composite == 15 ||
                         composite == 16 || composite == 17) &&
                        have_named_val) {
                        /* DEVICE-HAL phase61: 相邻差恒定步长账;
                         * phase62 composite13 步长上界 <=2;
                         * phase63 composite14 步长恰一;
                         * phase64 composite15 恰一加首值零;
                         * phase65 composite16 再加末值二三;
                         * phase66 composite17 末值恰三 */
                        uint32_t step = val - last_named_val;
                        if (composite == 13 && step > 2)
                            return 0; /* 步长超上界 */
                        if ((composite == 14 ||
                             composite == 15 ||
                             composite == 16 || composite == 17) && step != 1)
                            return 0; /* 步长非恰一 */
                        if (have_named_step &&
                            step != named_step)
                            return 0; /* 步长非恒定 */
                        named_step = step;
                        have_named_step = 1;
                    }
                    if ((composite == 15 || composite == 16 || composite == 17) &&
                        !have_named_val && val != 0)
                        return 0; /* phase64 首命名字段值非零 */
                    last_named_val = val; have_named_val = 1;
                    if (!dup) {
                        distinct_named++;
                        if (n_named_tags < 16)
                            seen_named_tags[n_named_tags++] =
                                (uint16_t)tag;
                    }
                }
            }
            if (composite && type == 7) {
                /* DEVICE-HAL phase50: UNDEFINED 复合内部形 */
                const uint8_t *v; uint32_t k2;
                seen_undefined = 1;
                if (cnt <= 4) v = e + 8;
                else {
                    uint32_t voff = le ?
                        (uint32_t)e[8] | ((uint32_t)e[9] << 8) |
                        ((uint32_t)e[10] << 16) |
                        ((uint32_t)e[11] << 24)
                      : uk_dv_exif_be32(e + 8);
                    v = b + base + voff;
                }
                if ((vendor == 7 && tag == 0x0001) ||
                    (vendor == 4 && tag == 0x0002)) {
                    /* Nikon/Panasonic 版本: 4 ASCII 数字非 0000 */
                    if (cnt != 4) return 0;
                    for (k2 = 0; k2 < 4; k2++)
                        if (v[k2] < '0' || v[k2] > '9')
                            return 0;
                    if (!memcmp(v, "0000", 4)) return 0;
                } else {
                    /* Canon/Sony/Nikon 复合 SHORT 数组形:
                     * 首 SHORT 恰字数, 其余字不全零 */
                    uint32_t first; int any = 0;
                    if ((cnt & 1) || cnt < 8 || cnt > 1024)
                        return 0;
                    first = le ? (uint32_t)v[0] |
                                 ((uint32_t)v[1] << 8)
                               : ((uint32_t)v[0] << 8) | v[1];
                    if (first != cnt / 2) return 0;
                    for (k2 = 2; k2 < cnt; k2++)
                        if (v[k2]) any = 1;
                    if (!any) return 0;
                    seen_composite = 1; /* DEVICE-HAL phase51 */
                    if (composite >= 2) {
                        /* 逐字枚举值域: ShotInfo <=0x03FF,
                         * 其余复合 <=0x00FF (登记子集) */
                        uint32_t lim = (vendor == 0 &&
                                        tag == 0x0004) ?
                                       0x03FFu : 0x00FFu;
                        for (k2 = 1; k2 < cnt / 2; k2++) {
                            uint32_t w = le ?
                                (uint32_t)v[2 * k2] |
                                ((uint32_t)v[2 * k2 + 1] << 8)
                              : ((uint32_t)v[2 * k2] << 8) |
                                v[2 * k2 + 1];
                            if (w > lim) return 0;
                        }
                    }
                    if (composite >= 3 && vendor == 0 &&
                        tag == 0x0001) {
                        /* DEVICE-HAL phase52: Canon
                         * CameraSettings 命名枚举逐字值集
                         * (宏距/自拍/画质/闪光/驱动/对焦) */
                        uint32_t wv[7]; uint32_t k3;
                        if (cnt / 2 < 7) return 0; /* 字数不足 */
                        seen_canon_settings = 1;
                        for (k3 = 1; k3 < 7; k3++)
                            wv[k3] = le ?
                                (uint32_t)v[2 * k3] |
                                ((uint32_t)v[2 * k3 + 1] << 8)
                              : ((uint32_t)v[2 * k3] << 8) |
                                v[2 * k3 + 1];
                        if (wv[1] > 2 || wv[2] > 2 ||
                            wv[3] < 1 || wv[3] > 9 ||
                            (wv[4] > 6 && wv[4] != 16) ||
                            wv[5] > 16 ||
                            (wv[6] > 10 &&
                             (wv[6] < 16 || wv[6] > 26)))
                            return 0; /* 命名值集外 */
                    }
                    if (composite >= 4 && vendor == 0 &&
                        (tag == 0x0004 || tag == 0x0012)) {
                        /* DEVICE-HAL phase53: Canon ShotInfo/
                         * AFInfo 命名枚举逐字值集 (登记子集) */
                        uint32_t wv[7]; uint32_t k3;
                        if (cnt / 2 < 7) return 0; /* 字数不足 */
                        seen_canon_shot_af = 1;
                        if (tag == 0x0004) seen_canon_shot = 1;
                        else seen_canon_af = 1; /* phase54 */
                        for (k3 = 1; k3 < 7; k3++)
                            wv[k3] = le ?
                                (uint32_t)v[2 * k3] |
                                ((uint32_t)v[2 * k3 + 1] << 8)
                              : ((uint32_t)v[2 * k3] << 8) |
                                v[2 * k3 + 1];
                        if (tag == 0x0004) { /* ShotInfo */
                            if (wv[1] > 5 || wv[2] > 4 ||
                                wv[3] > 2 ||
                                (wv[4] > 2 && wv[4] != 4 &&
                                 wv[4] != 8) ||
                                wv[5] > 7 || wv[6] > 1)
                                return 0; /* ShotInfo 值集外 */
                        } else { /* AFInfo */
                            if (wv[1] > 3 ||
                                (wv[2] != 1 && wv[2] != 9 &&
                                 wv[2] != 11 && wv[2] != 19 &&
                                 wv[2] != 45 && wv[2] != 61) ||
                                wv[3] > 60 || wv[4] > 3 ||
                                wv[5] > 2 || wv[6] > 2)
                                return 0; /* AFInfo 值集外 */
                        }
                    }
                    if ((composite == 19 || composite == 20 ||
                         composite == 21 || composite == 22 ||
                         composite == 23 || composite == 24 ||
                         composite == 25 || composite == 26 ||
                         composite == 27 || composite == 28 ||
                         composite == 29 || composite == 30) &&
                        vendor == 0 &&
                        (tag == 0x0001 || tag == 0x0004 ||
                         tag == 0x0012) && cnt / 2 != 7)
                        return 0; /* DEVICE-HAL phase68 Canon
                                     三复合各恰七字 */
                    if ((composite == 20 || composite == 21 ||
                         composite == 22 || composite == 23 ||
                         composite == 24 || composite == 25 ||
                         composite == 26 || composite == 27 ||
                         composite == 28 || composite == 29 || composite == 30) &&
                        vendor == 0 &&
                        (tag == 0x0001 || tag == 0x0004 ||
                         tag == 0x0012)) {
                        /* DEVICE-HAL phase69 Canon 三复合
                         * 词向量两两互异账 (恰七字已查);
                         * phase70 composite21/phase71 composite22
                         * phase72 composite23/phase73 composite24
                         * 同账供 Hamming */
                        int vi2 = tag == 0x0001 ? 0 :
                                  tag == 0x0004 ? 1 : 2;
                        uint32_t k3;
                        for (k3 = 0; k3 < 7; k3++)
                            canon_vec[vi2][k3] = le ?
                                (uint32_t)v[2 * k3] |
                                ((uint32_t)v[2 * k3 + 1] << 8)
                              : ((uint32_t)v[2 * k3] << 8) |
                                v[2 * k3 + 1];
                        canon_vec_seen[vi2] = 1;
                    }
                    if (composite >= 6 &&
                        ((vendor == 3 &&
                          (tag == 0x0114 || tag == 0x0115)) ||
                         (vendor == 7 && tag == 0x0011))) {
                        /* DEVICE-HAL phase55: Sony/Nikon 复合
                         * 命名枚举逐字值集 (登记子集) */
                        uint32_t wv[7]; uint32_t k3;
                        if (cnt / 2 < 7) return 0; /* 字数不足 */
                        seen_sony_nikon = 1;
                        for (k3 = 1; k3 < 7; k3++)
                            wv[k3] = le ?
                                (uint32_t)v[2 * k3] |
                                ((uint32_t)v[2 * k3 + 1] << 8)
                              : ((uint32_t)v[2 * k3] << 8) |
                                v[2 * k3 + 1];
                        if (vendor == 3) { /* Sony */
                            if (wv[1] > 4 ||
                                (wv[2] != 1 && wv[2] != 5 &&
                                 wv[2] != 9 && wv[2] != 15 &&
                                 wv[2] != 25 && wv[2] != 61) ||
                                wv[3] > 60 || wv[4] > 3 ||
                                wv[5] > 2 || wv[6] > 1)
                                return 0; /* Sony 值集外 */
                        } else { /* Nikon */
                            if (wv[1] > 4 || wv[2] > 5 ||
                                (wv[3] != 1 && wv[3] != 9 &&
                                 wv[3] != 11 && wv[3] != 19 &&
                                 wv[3] != 39 && wv[3] != 51) ||
                                wv[4] > 50 || wv[5] > 3 ||
                                wv[6] > 2)
                                return 0; /* Nikon 值集外 */
                        }
                    }
                }
            }
            (void)tsize;
        }
        { const uint8_t *e = b + base + table + 2 + count * 12;
          table = le ? (uint32_t)e[0] | ((uint32_t)e[1] << 8) |
                       ((uint32_t)e[2] << 16) |
                       ((uint32_t)e[3] << 24)
                     : uk_dv_exif_be32(e); }
    }
    if (composite && composite != 7 && composite != 8 &&
        composite != 9 && composite != 10 &&
        composite != 11 && composite != 12 &&
        composite != 13 && composite != 14 &&
        composite != 15 && composite != 16 && composite != 17 &&
        !seen_undefined)
        return 0;
    if (composite >= 2 && composite != 7 && composite != 8 &&
        composite != 9 && composite != 10 &&
        composite != 11 && composite != 12 &&
        composite != 13 && composite != 14 &&
        composite != 15 && composite != 16 && composite != 17 &&
        !seen_composite)
        return 0; /* phase51 */
    if ((composite == 3 || composite == 4) &&
        !seen_canon_settings)
        return 0; /* DEVICE-HAL phase52 须 Canon 设置在场 */
    if (composite == 4 && !seen_canon_shot_af)
        return 0; /* DEVICE-HAL phase53 须 Shot/AF 至少一在场 */
    if (composite == 5 && !(seen_canon_shot && seen_canon_af))
        return 0; /* DEVICE-HAL phase54 须 Shot+AF 双复合共存 */
    if (composite == 6 && !seen_sony_nikon)
        return 0; /* DEVICE-HAL phase55 须 Sony/Nikon 命名复合 */
    if (composite == 7 && seen_other_named < 3)
        return 0; /* DEVICE-HAL phase56 须其余厂商命名字段>=3 */
    if (composite == 16 &&
        (!have_named_val ||
         (last_named_val != 2 && last_named_val != 3)))
        return 0; /* DEVICE-HAL phase65 末命名字段值须恰二或三 */
    if (composite == 17 &&
        (!have_named_val || last_named_val != 3))
        return 0; /* DEVICE-HAL phase66 末命名字段值须恰三 */
    if ((composite == 18 || composite == 19 ||
         composite == 20 || composite == 21 ||
         composite == 22 || composite == 23 ||
         composite == 24 || composite == 25 ||
         composite == 26 || composite == 27 ||
         composite == 28 || composite == 29 || composite == 30) &&
        !(seen_canon_settings && seen_canon_shot &&
          seen_canon_af))
        return 0; /* DEVICE-HAL phase67-73 须 Canon
                     设置+Shot+AF 三复合共存 (96B 内夹具) */
    if (composite == 20) {
        /* DEVICE-HAL phase69: Canon 三复合词向量两两互异
         * (任两复合七字全同拒; 条目表 tag 升序已由
         * vendor_table_ok 基础面强制, 不重复冒充收紧) */
        int a, b2, k3;
        for (a = 0; a < 3; a++) {
            if (!canon_vec_seen[a]) return 0;
            for (b2 = a + 1; b2 < 3; b2++) {
                int same = 1;
                for (k3 = 0; k3 < 7; k3++)
                    if (canon_vec[a][k3] != canon_vec[b2][k3])
                        same = 0;
                if (same) return 0;
            }
        }
    }
    if (composite == 21 || composite == 22 ||
        composite == 23 || composite == 24 ||
        composite == 25 || composite == 26 ||
        composite == 27 || composite == 28 ||
        composite == 29 || composite == 30) {
        /* DEVICE-HAL phase70/71/72/73: Canon 三复合词向量
         * 两两 Hamming 距离 composite21 >=3 /
         * composite22 >=4 / composite23 >=5 /
         * composite24 >=6 (恰三 composite21 过、
         * composite22/23/24 拒, 恰四 composite22 过、
         * composite23/24 拒, 恰五 composite23 过、
         * composite24 拒, 恰六过; 首字同为字数七,
         * 距离在其余六字上计) */
        int a, b2, k3, need = composite >= 24 ? 6 :
                              composite == 23 ? 5 :
                              composite == 22 ? 4 : 3;
        for (a = 0; a < 3; a++) {
            if (!canon_vec_seen[a]) return 0;
            for (b2 = a + 1; b2 < 3; b2++) {
                int dist = 0;
                for (k3 = 0; k3 < 7; k3++)
                    if (canon_vec[a][k3] != canon_vec[b2][k3])
                        dist++;
                if (dist < need) return 0;
            }
        }
    }
    if (composite == 25 || composite == 26 ||
        composite == 27 || composite == 28 ||
        composite == 29 || composite == 30) {
        /* DEVICE-HAL phase74: Canon three composite word
         * sums (non-count words) pairwise distinct, on top
         * of Hamming >=6 (equal-sum pair rejected) */
        uint32_t sums[3]; int a, k3;
        for (a = 0; a < 3; a++) {
            if (!canon_vec_seen[a]) return 0;
            sums[a] = 0;
            for (k3 = 1; k3 < 7; k3++) sums[a] += canon_vec[a][k3];
        }
        if (sums[0] == sums[1] || sums[0] == sums[2] ||
            sums[1] == sums[2])
            return 0;
    }
    if (composite == 26 || composite == 27 ||
        composite == 28 || composite == 29 || composite == 30) {
        /* DEVICE-HAL phase75: Canon three composite
         * position-weighted sums (sum k*w[k], k=1..6 over
         * non-count words) pairwise distinct, on top of
         * Hamming >=6 and word-sum distinct (equal
         * weighted-sum pair rejected) */
        uint32_t wsums[3]; int a, k3;
        for (a = 0; a < 3; a++) {
            if (!canon_vec_seen[a]) return 0;
            wsums[a] = 0;
            for (k3 = 1; k3 < 7; k3++)
                wsums[a] += (uint32_t)k3 * canon_vec[a][k3];
        }
        if (wsums[0] == wsums[1] || wsums[0] == wsums[2] ||
            wsums[1] == wsums[2])
            return 0;
    }
    if (composite == 27 || composite == 28 ||
        composite == 29 || composite == 30) {
        /* DEVICE-HAL phase76: Canon three composite squared
         * sums (sum w[k]^2, k=1..6 over non-count words)
         * pairwise distinct, on top of Hamming >=6 and
         * word-sum/weighted-sum distinct (equal squared-sum
         * pair rejected) */
        uint32_t qsums[3]; int a, k3;
        for (a = 0; a < 3; a++) {
            if (!canon_vec_seen[a]) return 0;
            qsums[a] = 0;
            for (k3 = 1; k3 < 7; k3++)
                qsums[a] += canon_vec[a][k3] * canon_vec[a][k3];
        }
        if (qsums[0] == qsums[1] || qsums[0] == qsums[2] ||
            qsums[1] == qsums[2])
            return 0;
    }
    if (composite == 28 || composite == 29 || composite == 30) {
        /* DEVICE-HAL phase77: Canon three composite cubed
         * sums (sum w[k]^3, k=1..6 over non-count words)
         * pairwise distinct, on top of Hamming >=6 and
         * word-sum/weighted-sum/squared-sum distinct
         * (equal cubed-sum pair rejected) */
        uint32_t csums[3]; int a, k3;
        for (a = 0; a < 3; a++) {
            if (!canon_vec_seen[a]) return 0;
            csums[a] = 0;
            for (k3 = 1; k3 < 7; k3++)
                csums[a] += canon_vec[a][k3] *
                            canon_vec[a][k3] *
                            canon_vec[a][k3];
        }
        if (csums[0] == csums[1] || csums[0] == csums[2] ||
            csums[1] == csums[2])
            return 0;
    }
    if (composite == 29 || composite == 30) {
        /* DEVICE-HAL phase78: Canon three composite
         * fourth-power sums (sum w[k]^4, k=1..6 over
         * non-count words) pairwise distinct, on top of
         * Hamming >=6 and word/weighted/squared/cubed
         * distinct (equal fourth-power pair rejected) */
        uint64_t fsums[3]; int a, k3;
        for (a = 0; a < 3; a++) {
            uint64_t s = 0;
            if (!canon_vec_seen[a]) return 0;
            for (k3 = 1; k3 < 7; k3++) {
                uint64_t w = canon_vec[a][k3];
                s += w * w * w * w;
            }
            fsums[a] = s;
        }
        if (fsums[0] == fsums[1] || fsums[0] == fsums[2] ||
            fsums[1] == fsums[2])
            return 0;
    }
    if (composite == 30) {
        /* DEVICE-HAL phase79: Canon three composite
         * position-weighted squared sums (sum k*w[k]^2,
         * k=1..6) pairwise distinct, on top of Hamming
         * >=6 and word/weighted/squared/cubed/fourth-
         * power distinct (equal pair rejected) */
        uint64_t wsums[3]; int a, k3;
        for (a = 0; a < 3; a++) {
            uint64_t t = 0;
            if (!canon_vec_seen[a]) return 0;
            for (k3 = 1; k3 < 7; k3++) {
                uint64_t w = canon_vec[a][k3];
                t += (uint64_t)k3 * w * w;
            }
            wsums[a] = t;
        }
        if (wsums[0] == wsums[1] || wsums[0] == wsums[2] ||
            wsums[1] == wsums[2])
            return 0;
    }
    if (composite == 18 || composite == 19 ||
        composite == 20 || composite == 21 ||
        composite == 22 || composite == 23 ||
        composite == 24 || composite == 25 ||
        composite == 26 || composite == 27 ||
        composite == 28 || composite == 29 || composite == 30) {
        /* DEVICE-HAL phase67: 全文恰一厂商头形 (双头嵌入拒) */
        static const struct { const char *h; uint32_t n; }
        hdrs[] = {{"Canon\0",6},{"OLYMP\0",6},
            {"OM SYSTEM\0",10},{"SONY DSC \0",10},
            {"Panasonic\0",10},{"PENTAX \0",8},{"AOC\0",4},
            {"Nikon\0",6},{"FUJIFILM",8}};
        uint32_t pos; size_t hi; int hits = 0;
        for (hi = 0; hi < sizeof(hdrs) / sizeof(hdrs[0]); hi++)
            for (pos = 0; pos + hdrs[hi].n <= len; pos++)
                if (!memcmp(b + pos, hdrs[hi].h, hdrs[hi].n))
                    hits++;
        if (hits != 1) return 0;
    }
    if (composite == 8 || composite == 9 || composite == 10 ||
        composite == 11 || composite == 12 ||
        composite == 13 || composite == 14 ||
        composite == 15 || composite == 16 || composite == 17) {
        /* DEVICE-HAL phase57: 不同命名字段>=3 且全文恰一
         * 厂商头形 (双头嵌入拒) */
        static const struct { const char *h; uint32_t n; }
        hdrs[] = {{"Canon\0",6},{"OLYMP\0",6},
            {"OM SYSTEM\0",10},{"SONY DSC \0",10},
            {"Panasonic\0",10},{"PENTAX \0",8},{"AOC\0",4},
            {"Nikon\0",6},{"FUJIFILM",8}};
        uint32_t pos; size_t hi; int hits = 0;
        if (distinct_named < 3) return 0;
        for (hi = 0; hi < sizeof(hdrs) / sizeof(hdrs[0]); hi++)
            for (pos = 0; pos + hdrs[hi].n <= len; pos++)
                if (!memcmp(b + pos, hdrs[hi].h, hdrs[hi].n))
                    hits++;
        if (hits != 1) return 0;
    }
    return chain > 0;
}
/* DEVICE-HAL phase49: ICC 3x3 s15Fixed16 矩阵形 (对角
 * (0,2], 非对角 [-1,1]; chad 另查逐行和 [0.5,1.5]) */
static int uk_dv_exif_icc_matrix_ok(const uint8_t *q, int row_sum) {
    int i, j;
    for (i = 0; i < 3; i++) {
        int64_t sum = 0;
        for (j = 0; j < 3; j++) {
            int32_t v = (int32_t)uk_dv_exif_be32(
                q + (i * 3 + j) * 4);
            if (i == j) {
                if (v <= 0 || v > (2 << 16)) return 0;
            } else if (v < -(1 << 16) || v > (1 << 16))
                return 0;
            sum += v;
        }
        if (row_sum && (sum < (1 << 15) || sum > (3 << 15)))
            return 0; /* 行和 [0.5,1.5] */
    }
    return 1;
}
/* DEVICE-HAL phase49: ICC chad/A2B0/B2A0 tag 数据语义 */
static int uk_dv_exif_icc_chad_a2b_b2a_ok(uk_dv *d) {
    const uint8_t *p; uint32_t len, count, table_end, i;
    int seen = 0;
    if (!d->camera_exif_ext13_set ||
        d->camera_exif_intercolor_profile_len < 132)
        return 0; /* 须在场且容纳 tag 表 */
    p = d->camera_exif_intercolor_profile;
    len = d->camera_exif_intercolor_profile_len;
    count = uk_dv_exif_be32(p + 128);
    if (!count || count > 16) return 0;
    table_end = 132 + count * 12;
    if (table_end > len) return 0;
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, size, j; const uint8_t *q;
        int is_chad = !memcmp(e, "chad", 4);
        int is_lut = !memcmp(e, "A2B0", 4) ||
                     !memcmp(e, "B2A0", 4);
        if (!is_chad && !is_lut) continue;
        for (j = 0; j < i; j++)
            if (!memcmp(p + 132 + j * 12, e, 4))
                return 0; /* 重复 tag */
        seen++;
        off = uk_dv_exif_be32(e + 4);
        size = uk_dv_exif_be32(e + 8);
        if (off % 4 || off < table_end || size < 8 ||
            (uint64_t)off + size > len) return 0;
        q = p + off;
        if (q[4] || q[5] || q[6] || q[7]) return 0; /* 保留零 */
        if (is_chad) {
            if (memcmp(q, "sf32", 4) || size != 44)
                return 0; /* chad 须 sf32 恰 44 */
            if (!uk_dv_exif_icc_matrix_ok(q + 8, 1))
                return 0;
        } else if (!memcmp(q, "mft1", 4) ||
                   !memcmp(q, "mft2", 4)) {
            uint32_t in = q[8], out = q[9], grid = q[10];
            uint64_t clut = out, want; uint32_t k;
            if (in < 1 || in > 4 || out < 1 || out > 4 ||
                grid < 2) return 0;
            for (k = 0; k < in; k++) clut *= grid;
            if (!uk_dv_exif_icc_matrix_ok(q + 12, 0))
                return 0;
            if (q[3] == '1') {
                want = 48 + (uint64_t)in * 256 + clut +
                       (uint64_t)out * 256;
            } else {
                uint32_t ine, oute;
                if (size < 52) return 0;
                ine = ((uint32_t)q[48] << 8) | q[49];
                oute = ((uint32_t)q[50] << 8) | q[51];
                if (ine < 2 || oute < 2) return 0;
                want = 52 + (uint64_t)in * ine * 2 +
                       clut * 2 + (uint64_t)out * oute * 2;
            }
            if (want != size) return 0; /* LUT 尺寸精确 */
        } else if (!memcmp(q, "mAB ", 4) ||
                   !memcmp(q, "mBA ", 4)) {
            int any_off = 0, k;
            if (size < 32 || q[8] < 1 || q[8] > 4 ||
                q[9] < 1 || q[9] > 4) return 0;
            for (k = 0; k < 5; k++) {
                uint32_t o = uk_dv_exif_be32(q + 12 + k * 4);
                if (!o) continue;
                any_off = 1;
                if (o % 4 || o < 32 || o + 8 > size)
                    return 0; /* 偏移对齐在界内 */
                if ((k == 0 || k == 2 || k == 4) &&
                    memcmp(q + o, "curv", 4) &&
                    memcmp(q + o, "para", 4))
                    return 0; /* 曲线偏移须 curv/para */
            }
            if (!any_off) return 0; /* 全空 mAB 不计 */
        } else return 0; /* LUT 型须 mft1/mft2/mAB/mBA */
    }
    return seen > 0; /* 至少一在场 */
}
/* DEVICE-HAL phase49: JIS 四态共存单趟扫描 (汉字 ESC$B/@、
 * 罗马 ESC(J、半角 ESC(I、X 0212 ESC$(D 各非空段, 段以
 * 任一转义或串尾收尾计; 双字节态成对/半角字节域校验) */
static int uk_dv_exif_jis_four_state(const uint8_t *b,
                                     uint32_t len) {
    /* state: 0 ASCII 1 汉字 2 罗马 3 半角 4 X 0212 */
    uint32_t i = 0; int state = 0, units = 0;
    int seen_kanji = 0, seen_roman = 0, seen_half = 0,
        seen_x0212 = 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (units) {
                if (state == 1) seen_kanji = 1;
                else if (state == 2) seen_roman = 1;
                else if (state == 3) seen_half = 1;
                else if (state == 4) seen_x0212 = 1;
            }
            state = 0; units = 0;
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                i += 3;
            } else return 0;
        } else if (state == 1 || state == 4) {
            if (i + 1 >= len || b[i] < 0x21 || b[i] > 0x7E ||
                b[i + 1] < 0x21 || b[i + 1] > 0x7E)
                return 0;
            units++; i += 2;
        } else if (state == 3) {
            if (b[i] < 0x21 || b[i] > 0x5F) return 0;
            units++; i++;
        } else if (state == 2) {
            if (b[i] != 0x09 && (b[i] < 0x20 || b[i] > 0x7E))
                return 0;
            units++; i++;
        } else i++;
    }
    if (units) {
        if (state == 1) seen_kanji = 1;
        else if (state == 2) seen_roman = 1;
        else if (state == 3) seen_half = 1;
        else if (state == 4) seen_x0212 = 1;
    }
    return seen_kanji && seen_roman && seen_half && seen_x0212;
}
/* DEVICE-HAL phase49: 编码期私有语义/chad-A2B-B2A/四态
 * 校验 (口径见头文件); 返回 1 一致 / 0 违例。 */
static int uk_dv_exif_ext44_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_private_semantics &&
        !uk_dv_exif_makernote_private_ok(d, 0))
        return 0; /* 私有 tag 子集语义须成立 */
    if (d->camera_exif_strict_icc_chad_a2b_b2a &&
        !uk_dv_exif_icc_chad_a2b_b2a_ok(d))
        return 0; /* chad/A2B0/B2A0 数据须成立 */
    if (d->camera_exif_strict_jis_four_state_coexist &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_four_state(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0; /* 四态非空段须共存 */
    return 1;
}
/* DEVICE-HAL phase50: ext45 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext45_clear_state(uk_dv *d) {
    d->camera_exif_ext45_set = 0;
    d->camera_exif_strict_makernote_undefined_composite = 0;
    d->camera_exif_strict_icc_mab_clut_matrix = 0;
    d->camera_exif_strict_jis_four_state_order_repeat = 0;
    d->camera_exif_ext45_frames = 0;
    d->camera_exif_ext45_rejected = 0;
}
/* DEVICE-HAL phase50: ICC mAB/mBA CLUT 数据 + 3x4 矩阵语义
 * (矩阵与 CLUT 均在场; 曲线 curv 计数/para 型参数在界内) */
static int uk_dv_exif_icc_mab_clut_matrix_ok(uk_dv *d) {
    const uint8_t *p; uint32_t len, count, table_end, i;
    int seen = 0;
    if (!d->camera_exif_ext13_set ||
        d->camera_exif_intercolor_profile_len < 132)
        return 0;
    p = d->camera_exif_intercolor_profile;
    len = d->camera_exif_intercolor_profile_len;
    count = uk_dv_exif_be32(p + 128);
    if (!count || count > 16) return 0;
    table_end = 132 + count * 12;
    if (table_end > len) return 0;
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, size, j, offs[5]; const uint8_t *q;
        int k, a, b2;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        for (j = 0; j < i; j++)
            if (!memcmp(p + 132 + j * 12, e, 4))
                return 0; /* 重复 tag */
        off = uk_dv_exif_be32(e + 4);
        size = uk_dv_exif_be32(e + 8);
        if (off % 4 || off < table_end || size < 32 ||
            (uint64_t)off + size > len) return 0;
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue; /* mft 型不计本面 */
        seen++;
        if (q[4] || q[5] || q[6] || q[7]) return 0;
        if (q[8] < 1 || q[8] > 4 || q[9] < 1 || q[9] > 4)
            return 0; /* 通道 1..4 */
        if (q[10] || q[11]) return 0; /* 填充零 */
        for (k = 0; k < 5; k++) {
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
            if (!offs[k]) continue;
            if (offs[k] % 4 || offs[k] < 32 ||
                offs[k] + 8 > size) return 0;
            for (a = 0; a < k; a++)
                if (offs[a] == offs[k]) return 0; /* 偏移重合 */
        }
        if (!offs[1] || !offs[3]) return 0; /* 矩阵/CLUT 须在场 */
        /* 矩阵 3x4: 对角 (0,2] 非对角 [-1,1] 平移 [-2,2] */
        if (offs[1] + 48 > size) return 0;
        for (a = 0; a < 3; a++)
            for (b2 = 0; b2 < 4; b2++) {
                int32_t v = (int32_t)uk_dv_exif_be32(
                    q + offs[1] + (a * 4 + b2) * 4);
                if (b2 == 3) {
                    if (v < -(2 << 16) || v > (2 << 16))
                        return 0;
                } else if (a == b2) {
                    if (v <= 0 || v > (2 << 16)) return 0;
                } else if (v < -(1 << 16) || v > (1 << 16))
                    return 0;
            }
        /* CLUT: 网格维数/精度/精确数据尺寸/非常量 */
        { const uint8_t *c = q + offs[3];
          uint64_t entries = q[9]; uint32_t prec, t;
          int varied = 0;
          if (offs[3] + 20 > size) return 0;
          for (k = 0; k < 16; k++) {
              if (k < q[8]) {
                  if (c[k] < 2 || c[k] > 16) return 0;
                  entries *= c[k];
              } else if (c[k]) return 0; /* 余维零 */
          }
          prec = c[16];
          if (prec != 1 && prec != 2) return 0;
          if (c[17] || c[18] || c[19]) return 0; /* 填充零 */
          if ((uint64_t)offs[3] + 20 + entries * prec > size)
              return 0; /* CLUT 数据截断 */
          for (t = 1; t < entries * prec; t++)
              if (c[20 + t] != c[20]) varied = 1;
          if (!varied) return 0; /* 常量 CLUT 不计 */
        }
        /* 曲线 B/M/A: curv 计数 / para 功能型参数在界内 */
        for (k = 0; k < 5; k += 2) {
            const uint8_t *c; uint32_t need;
            if (!offs[k]) continue;
            c = q + offs[k];
            if (c[4] || c[5] || c[6] || c[7]) return 0;
            if (!memcmp(c, "curv", 4)) {
                uint32_t cnt = uk_dv_exif_be32(c + 8);
                need = 12 + cnt * 2;
                if (cnt > 4096 || offs[k] + need > size)
                    return 0;
            } else if (!memcmp(c, "para", 4)) {
                static const uint8_t np[5] = {1, 3, 4, 5, 7};
                uint32_t fn = ((uint32_t)c[8] << 8) | c[9];
                if (c[10] || c[11] || fn > 4) return 0;
                need = 12 + (uint32_t)np[fn] * 4;
                if (offs[k] + need > size) return 0;
            } else return 0;
        }
    }
    return seen > 0; /* 至少一 mAB/mBA 在场 */
}
/* DEVICE-HAL phase50: JIS 四态顺序/重复/混用 (首次序
 * 汉字->罗马->半角->X0212, 至少一重复非空段, 汉字段
 * ESC$B 与 ESC$@ 混用, ESC(B 复位收尾) */
static int uk_dv_exif_jis_four_state_order_repeat(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, units = 0, form = 0;
    int first[5] = {0, 0, 0, 0, 0}, order = 0, segments = 0;
    int kanji_b = 0, kanji_at = 0, last_reset = 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (units) {
                segments++;
                if (!first[state]) first[state] = ++order;
                if (state == 1) {
                    if (form == 'B') kanji_b = 1;
                    else kanji_at = 1;
                }
            }
            state = 0; units = 0; last_reset = 0;
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; form = b[i + 2]; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                last_reset = 1; i += 3;
            } else return 0;
        } else if (state == 1 || state == 4) {
            if (i + 1 >= len || b[i] < 0x21 || b[i] > 0x7E ||
                b[i + 1] < 0x21 || b[i + 1] > 0x7E)
                return 0;
            units++; i += 2;
        } else if (state == 3) {
            if (b[i] < 0x21 || b[i] > 0x5F) return 0;
            units++; i++;
        } else if (state == 2) {
            if (b[i] != 0x09 && (b[i] < 0x20 || b[i] > 0x7E))
                return 0;
            units++; i++;
        } else i++;
    }
    if (units) {
        segments++;
        if (!first[state]) first[state] = ++order;
        if (state == 1) {
            if (form == 'B') kanji_b = 1; else kanji_at = 1;
        }
    }
    return first[1] == 1 && first[2] == 2 && first[3] == 3 &&
           first[4] == 4 && segments >= 5 &&
           kanji_b && kanji_at && last_reset;
}
/* DEVICE-HAL phase50: 编码期复合/CLUT/顺序校验 */
static int uk_dv_exif_ext45_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_undefined_composite &&
        !uk_dv_exif_makernote_private_ok(d, 1))
        return 0;
    if (d->camera_exif_strict_icc_mab_clut_matrix &&
        !uk_dv_exif_icc_mab_clut_matrix_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_four_state_order_repeat &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_four_state_order_repeat(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase51: ext46 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext46_clear_state(uk_dv *d) {
    d->camera_exif_ext46_set = 0;
    d->camera_exif_strict_makernote_composite_enum_ranges = 0;
    d->camera_exif_strict_icc_mab_curve_clut_corners = 0;
    d->camera_exif_strict_jis_segment_limits_ascii_mix = 0;
    d->camera_exif_ext46_frames = 0;
    d->camera_exif_ext46_rejected = 0;
}
/* DEVICE-HAL phase51: ICC mAB/mBA 曲线单调 + CLUT 角点
 * (先合 ext45 矩阵/CLUT 形, 再逐 mAB 查曲线/CLUT 语义) */
static int uk_dv_exif_icc_mab_curve_clut_corners_ok(uk_dv *d) {
    const uint8_t *p; uint32_t len, count, table_end, i;
    int seen = 0;
    if (!uk_dv_exif_icc_mab_clut_matrix_ok(d)) return 0;
    p = d->camera_exif_intercolor_profile;
    len = d->camera_exif_intercolor_profile_len;
    count = uk_dv_exif_be32(p + 128);
    table_end = 132 + count * 12;
    (void)len; (void)table_end;
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, size, offs[5]; const uint8_t *q;
        int k, evaluated = 0;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        size = uk_dv_exif_be32(e + 8);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        for (k = 0; k < 5; k++)
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
        /* 曲线 B/M/A: curv 单调端点 / para gamma 值域 */
        for (k = 0; k < 5; k += 2) {
            const uint8_t *c;
            if (!offs[k]) continue;
            c = q + offs[k];
            if (!memcmp(c, "curv", 4)) {
                uint32_t cnt = uk_dv_exif_be32(c + 8), t;
                uint32_t prev = 0, first = 0, last = 0;
                if (!cnt) continue; /* 恒等曲线不计求值 */
                evaluated = 1;
                if (cnt == 1) { /* gamma u8Fixed8 (0,3] */
                    uint32_t g = ((uint32_t)c[12] << 8) | c[13];
                    if (!g || g > 3 * 256) return 0;
                    continue;
                }
                for (t = 0; t < cnt; t++) {
                    uint32_t v = ((uint32_t)c[12 + 2 * t] << 8) |
                                 c[13 + 2 * t];
                    if (t && v < prev) return 0; /* 非单调 */
                    if (!t) first = v;
                    prev = last = v;
                }
                if (first > 0x1000 || last < 0xF000 ||
                    first >= last)
                    return 0; /* 端点/常量 */
            } else { /* para: gamma (0,3], 余参 |v|<=2 */
                static const uint8_t np[5] = {1, 3, 4, 5, 7};
                uint32_t fn = ((uint32_t)c[8] << 8) | c[9], t;
                int32_t g = (int32_t)uk_dv_exif_be32(c + 12);
                evaluated = 1;
                if (g <= 0 || g > (3 << 16)) return 0;
                for (t = 1; t < (uint32_t)np[fn]; t++) {
                    int32_t v = (int32_t)uk_dv_exif_be32(
                        c + 12 + t * 4);
                    if (v < -(2 << 16) || v > (2 << 16))
                        return 0;
                }
            }
        }
        if (!evaluated) return 0; /* 至少一可求值曲线 */
        /* CLUT 角点: 首角暗 / 尾角亮 / 原点边单调 */
        { const uint8_t *c = q + offs[3];
          uint32_t in = q[8], out = q[9], prec = c[16];
          uint32_t maxv = prec == 1 ? 255u : 65535u;
          uint64_t entries = 1; uint32_t ch, dim;
          for (dim = 0; dim < in; dim++) entries *= c[dim];
          for (ch = 0; ch < out; ch++) {
              uint32_t first, last;
              const uint8_t *fp = c + 20 + (uint64_t)ch * prec;
              const uint8_t *lp = c + 20 +
                  ((entries - 1) * out + ch) * prec;
              first = prec == 1 ? fp[0] :
                      ((uint32_t)fp[0] << 8) | fp[1];
              last = prec == 1 ? lp[0] :
                     ((uint32_t)lp[0] << 8) | lp[1];
              if (first > maxv / 8 || last < 3 * maxv / 4)
                  return 0; /* 角点明暗 */
          }
          for (dim = 0; dim < in; dim++) {
              uint32_t stride = 1, step, prev = 0;
              ch = dim < out ? dim : out - 1;
              for (k = (int)dim + 1; k < (int)in; k++)
                  stride *= c[k];
              for (step = 0; step < c[dim]; step++) {
                  const uint8_t *vp = c + 20 +
                      ((uint64_t)step * stride * out + ch) * prec;
                  uint32_t v = prec == 1 ? vp[0] :
                      ((uint32_t)vp[0] << 8) | vp[1];
                  if (step && v < prev) return 0; /* 边递减 */
                  prev = v;
              }
          }
        }
        (void)size;
    }
    return seen > 0;
}
/* DEVICE-HAL phase51: JIS 段长上限 + ASCII 段混排
 * (四态共存, 汉字/X0212 段 <=16, 罗马/半角/ASCII <=32,
 * 非空段 <=12, 至少一可打印 ASCII 段) */
static int uk_dv_exif_jis_segment_limits_ascii_mix(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, units = 0, segments = 0;
    int seen[5] = {0, 0, 0, 0, 0};
    while (i < len) {
        if (b[i] == 0x1B) {
            if (units) {
                segments++; seen[state] = 1;
                if (units > ((state == 1 || state == 4) ?
                             16 : 32))
                    return 0; /* 段长超限 */
            }
            state = 0; units = 0;
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3; /* ASCII 段 */
            } else return 0;
        } else if (state == 1 || state == 4) {
            if (i + 1 >= len || b[i] < 0x21 || b[i] > 0x7E ||
                b[i + 1] < 0x21 || b[i + 1] > 0x7E)
                return 0;
            units++; i += 2;
        } else if (state == 3) {
            if (b[i] < 0x21 || b[i] > 0x5F) return 0;
            units++; i++;
        } else if (state == 2) {
            if (b[i] != 0x09 && (b[i] < 0x20 || b[i] > 0x7E))
                return 0;
            units++; i++;
        } else { /* ASCII: 可打印, 控制字节拒 */
            if (b[i] < 0x20 || b[i] > 0x7E) return 0;
            units++; i++;
        }
    }
    if (units) {
        segments++; seen[state] = 1;
        if (units > ((state == 1 || state == 4) ? 16 : 32))
            return 0;
    }
    return seen[0] && seen[1] && seen[2] && seen[3] &&
           seen[4] && segments <= 12;
}
/* DEVICE-HAL phase51: 编码期枚举/单调角点/段长校验 */
static int uk_dv_exif_ext46_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_composite_enum_ranges &&
        !uk_dv_exif_makernote_private_ok(d, 2))
        return 0;
    if (d->camera_exif_strict_icc_mab_curve_clut_corners &&
        !uk_dv_exif_icc_mab_curve_clut_corners_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_segment_limits_ascii_mix &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_segment_limits_ascii_mix(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase52: ext47 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext47_clear_state(uk_dv *d) {
    d->camera_exif_ext47_set = 0;
    d->camera_exif_strict_makernote_canon_named_enum = 0;
    d->camera_exif_strict_icc_curve_samples_clut_edges = 0;
    d->camera_exif_strict_jis_ascii_roman_yen_overline_mix = 0;
    d->camera_exif_ext47_frames = 0;
    d->camera_exif_ext47_rejected = 0;
}
/* DEVICE-HAL phase52: ICC 曲线采样点 + CLUT 全边单调
 * (先合 ext46 单调/角点, 再逐 mAB 查采样与全边) */
static int uk_dv_exif_icc_curve_samples_clut_edges_ok(uk_dv *d) {
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_mab_curve_clut_corners_ok(d)) return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[5]; const uint8_t *q;
        int k;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        for (k = 0; k < 5; k++)
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
        /* 曲线采样: gamma 下限 / 插值采样值域 / para 斜率 */
        for (k = 0; k < 5; k += 2) {
            const uint8_t *c;
            if (!offs[k]) continue;
            c = q + offs[k];
            if (!memcmp(c, "curv", 4)) {
                uint32_t cnt = uk_dv_exif_be32(c + 8);
                if (!cnt) continue; /* 恒等不计 */
                if (cnt == 1) { /* gamma u8Fixed8 [0.25,3] */
                    uint32_t g = ((uint32_t)c[12] << 8) | c[13];
                    if (g < 64 || g > 3 * 256) return 0;
                    continue;
                }
                { /* 0.25/0.5/0.75 线性插值采样 */
                  uint32_t samp[3]; int t;
                  for (t = 0; t < 3; t++) {
                      uint32_t num = (cnt - 1) * (uint32_t)(t + 1);
                      uint32_t idx = num / 4, rem = num % 4;
                      uint32_t v0 = ((uint32_t)c[12 + 2 * idx] << 8) |
                                    c[13 + 2 * idx];
                      uint32_t v1 = idx + 1 < cnt ?
                          ((uint32_t)c[12 + 2 * (idx + 1)] << 8) |
                          c[13 + 2 * (idx + 1)] : v0;
                      samp[t] = (v0 * (4 - rem) + v1 * rem) / 4;
                  }
                  if (!(samp[0] < samp[1] && samp[1] < samp[2]))
                      return 0; /* 采样严格递增 */
                  if (samp[0] < 0x0800 || samp[0] > 0xC000 ||
                      samp[1] < 0x1000 || samp[1] > 0xE000 ||
                      samp[2] < 0x4000 || samp[2] > 0xF800)
                      return 0; /* 采样值域 */
                }
            } else { /* para: gamma [0.25,3], 型>=1 斜率 (0,2] */
                uint32_t fn = ((uint32_t)c[8] << 8) | c[9];
                int32_t g = (int32_t)uk_dv_exif_be32(c + 12);
                if (g < (1 << 14) || g > (3 << 16)) return 0;
                if (fn >= 1) {
                    int32_t a = (int32_t)uk_dv_exif_be32(c + 16);
                    if (a <= 0 || a > (2 << 16)) return 0;
                }
            }
        }
        /* CLUT 全边: 每输入维、其余维角点固定, 逐通道单调 */
        { const uint8_t *c = q + offs[3];
          uint32_t in = q[8], out = q[9], prec = c[16];
          uint32_t dim, mask, step, ch;
          for (dim = 0; dim < in; dim++) {
              uint32_t others = in - 1, combos = 1u << others;
              for (mask = 0; mask < combos; mask++) {
                  uint32_t coord[4] = {0, 0, 0, 0};
                  uint32_t oi = 0, dd;
                  for (dd = 0; dd < in; dd++) {
                      if (dd == dim) continue;
                      if (mask & (1u << oi))
                          coord[dd] = c[dd] - 1; /* 角点固定 */
                      oi++;
                  }
                  for (ch = 0; ch < out; ch++) {
                      uint32_t prev = 0;
                      for (step = 0; step < c[dim]; step++) {
                          uint64_t entry = 0;
                          const uint8_t *vp; uint32_t v;
                          coord[dim] = step;
                          for (dd = 0; dd < in; dd++)
                              entry = entry * c[dd] + coord[dd];
                          vp = c + 20 + (entry * out + ch) * prec;
                          v = prec == 1 ? vp[0] :
                              ((uint32_t)vp[0] << 8) | vp[1];
                          if (step && v < prev)
                              return 0; /* 全边递减 */
                          prev = v;
                      }
                  }
              }
          }
        }
    }
    return seen > 0;
}
/* DEVICE-HAL phase52: JIS ASCII/罗马 0x5C/0x7E 混排
 * (先合 ext46 段长混排, 再查 ASCII 段与罗马段各同含两字节) */
static int uk_dv_exif_jis_ascii_roman_yen_overline_mix(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0;
    int seg_bs = 0, seg_tilde = 0;
    int ascii_mix = 0, roman_mix = 0;
    if (!uk_dv_exif_jis_segment_limits_ascii_mix(b, len))
        return 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (seg_bs && seg_tilde) {
                if (state == 0) ascii_mix = 1;
                else if (state == 2) roman_mix = 1;
            }
            seg_bs = seg_tilde = 0; state = 0;
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if ((state == 0 || state == 2)) {
                if (b[i] == 0x5C) seg_bs = 1;
                if (b[i] == 0x7E) seg_tilde = 1;
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    if (seg_bs && seg_tilde) {
        if (state == 0) ascii_mix = 1;
        else if (state == 2) roman_mix = 1;
    }
    return ascii_mix && roman_mix;
}
/* DEVICE-HAL phase52: 编码期命名/采样全边/混排校验 */
static int uk_dv_exif_ext47_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_named_enum &&
        !uk_dv_exif_makernote_private_ok(d, 3))
        return 0;
    if (d->camera_exif_strict_icc_curve_samples_clut_edges &&
        !uk_dv_exif_icc_curve_samples_clut_edges_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_ascii_roman_yen_overline_mix &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_ascii_roman_yen_overline_mix(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase53: ext48 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext48_clear_state(uk_dv *d) {
    d->camera_exif_ext48_set = 0;
    d->camera_exif_strict_makernote_canon_shot_af_named_enum = 0;
    d->camera_exif_strict_icc_matrix_curve_clut_interior = 0;
    d->camera_exif_strict_jis_roman_full_byte_domain = 0;
    d->camera_exif_ext48_frames = 0;
    d->camera_exif_ext48_rejected = 0;
}
/* DEVICE-HAL phase53: ICC 矩阵+M 曲线复合采样界 + CLUT
 * 全部轴平行网格线单调 (先合 ext47 采样/全边) */
static int uk_dv_exif_icc_matrix_curve_clut_interior_ok(uk_dv *d) {
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_curve_samples_clut_edges_ok(d)) return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[5]; const uint8_t *q, *mc;
        int k;
        int64_t s_lo, s_hi; /* Q16 采样界: t=0.25 下界/t=0.75 上界 */
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        for (k = 0; k < 5; k++)
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
        if (!offs[2]) return 0; /* M 曲线须在场复合 */
        mc = q + offs[2];
        if (!memcmp(mc, "curv", 4)) {
            uint32_t cnt = uk_dv_exif_be32(mc + 8);
            if (!cnt) return 0; /* M 恒等不计复合曲线 */
            if (cnt == 1) { /* gamma [0.25,3]: 保守采样界 */
                s_lo = 1024; /* 0.25^3 */
                s_hi = 60981; /* 0.75^0.25 近似 */
            } else { /* 表曲线精确插值采样 (同 phase52) */
                uint32_t samp[2]; int t;
                for (t = 0; t < 2; t++) {
                    uint32_t num = (cnt - 1) * (uint32_t)(t ? 3 : 1);
                    uint32_t idx = num / 4, rem = num % 4;
                    uint32_t v0 = ((uint32_t)mc[12 + 2 * idx] << 8) |
                                  mc[13 + 2 * idx];
                    uint32_t v1 = idx + 1 < cnt ?
                        ((uint32_t)mc[12 + 2 * (idx + 1)] << 8) |
                        mc[13 + 2 * (idx + 1)] : v0;
                    samp[t] = (v0 * (4 - rem) + v1 * rem) / 4;
                }
                s_lo = samp[0]; s_hi = samp[1];
            }
        } else { /* para: gamma 界另乘斜率 (型 0 斜率 1) */
            uint32_t fn = ((uint32_t)mc[8] << 8) | mc[9];
            int64_t a = fn >= 1 ?
                (int32_t)uk_dv_exif_be32(mc + 16) : (1 << 16);
            s_lo = 0;
            s_hi = 60981 * a / (1 << 16);
            if (s_hi > (2 << 16)) s_hi = 2 << 16;
        }
        /* 矩阵复合: 逐行行和为正, 输出界 [-0.25,1.25] */
        { const uint8_t *m = q + offs[1]; int row, col;
          for (row = 0; row < 3; row++) {
              int64_t rowsum = 0, trans, y_lo, y_hi;
              for (col = 0; col < 3; col++)
                  rowsum += (int32_t)uk_dv_exif_be32(
                      m + (row * 4 + col) * 4);
              trans = (int32_t)uk_dv_exif_be32(
                  m + (row * 4 + 3) * 4);
              if (rowsum <= 0) return 0; /* 复合非单调 */
              y_lo = rowsum * s_lo / (1 << 16) + trans;
              y_hi = rowsum * s_hi / (1 << 16) + trans;
              if (y_lo < -(1 << 14) || y_hi > (5 << 14))
                  return 0; /* 复合采样输出越界 */
          }
        }
        /* CLUT 全部网格线: 其余维任意固定坐标 (含内线) */
        { const uint8_t *c = q + offs[3];
          uint32_t in = q[8], out = q[9], prec = c[16];
          uint32_t dim, combo, step, ch;
          for (dim = 0; dim < in; dim++) {
              uint32_t combos = 1, dd;
              for (dd = 0; dd < in; dd++)
                  if (dd != dim) combos *= c[dd];
              for (combo = 0; combo < combos; combo++) {
                  uint32_t coord[4] = {0, 0, 0, 0};
                  uint32_t rem = combo;
                  for (dd = 0; dd < in; dd++) {
                      if (dd == dim) continue;
                      coord[dd] = rem % c[dd];
                      rem /= c[dd];
                  }
                  for (ch = 0; ch < out; ch++) {
                      uint32_t prev = 0;
                      for (step = 0; step < c[dim]; step++) {
                          uint64_t entry = 0;
                          const uint8_t *vp; uint32_t v;
                          coord[dim] = step;
                          for (dd = 0; dd < in; dd++)
                              entry = entry * c[dd] + coord[dd];
                          vp = c + 20 + (entry * out + ch) * prec;
                          v = prec == 1 ? vp[0] :
                              ((uint32_t)vp[0] << 8) | vp[1];
                          if (step && v < prev)
                              return 0; /* 网格线递减 */
                          prev = v;
                      }
                  }
              }
          }
        }
    }
    return seen > 0;
}
/* DEVICE-HAL phase53: JIS ASCII/罗马全字节域类覆盖
 * (先合 ext47 混排, 再查两段各自五类+0x5C/0x7E 同段) */
static int uk_dv_exif_jis_roman_full_byte_domain(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, mask = 0;
    int ascii_full = 0, roman_full = 0;
    if (!uk_dv_exif_jis_ascii_roman_yen_overline_mix(b, len))
        return 0;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (mask == 0x7F) {
                if (state == 0) ascii_full = 1;
                else if (state == 2) roman_full = 1;
            }
            mask = 0; state = 0;
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 0 || state == 2) {
                uint8_t ch = b[i];
                if (ch >= '0' && ch <= '9') mask |= 1;
                else if (ch >= 'A' && ch <= 'Z') mask |= 2;
                else if (ch >= 'a' && ch <= 'z') mask |= 4;
                else if (ch == 0x5C) mask |= 32;
                else if (ch == 0x7E) mask |= 64;
                else if (ch == ' ' ||
                         (state == 2 && ch == 0x09)) mask |= 16;
                else if (ch > 0x20 && ch < 0x7F) mask |= 8;
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    if (mask == 0x7F) {
        if (state == 0) ascii_full = 1;
        else if (state == 2) roman_full = 1;
    }
    return ascii_full && roman_full;
}
/* DEVICE-HAL phase53: 编码期 ShotAF/复合内线/全域校验 */
static int uk_dv_exif_ext48_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_shot_af_named_enum &&
        !uk_dv_exif_makernote_private_ok(d, 4))
        return 0;
    if (d->camera_exif_strict_icc_matrix_curve_clut_interior &&
        !uk_dv_exif_icc_matrix_curve_clut_interior_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_roman_full_byte_domain &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_roman_full_byte_domain(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase54: ext49 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext49_clear_state(uk_dv *d) {
    d->camera_exif_ext49_set = 0;
    d->camera_exif_strict_makernote_canon_shot_af_coexist_named = 0;
    d->camera_exif_strict_icc_full_chain_composite = 0;
    d->camera_exif_strict_jis_roman_byte_coverage = 0;
    d->camera_exif_ext49_frames = 0;
    d->camera_exif_ext49_rejected = 0;
}
/* DEVICE-HAL phase54: Q16 整数平方根 (gamma 保守界用) */
static uint32_t uk_dv_exif_isqrt64(uint64_t x) {
    uint64_t r = 0, bit = 1ULL << 62;
    while (bit > x) bit >>= 2;
    while (bit) {
        if (x >= r + bit) { x -= r + bit; r = (r >> 1) + bit; }
        else r >>= 1;
        bit >>= 2;
    }
    return (uint32_t)r;
}
/* DEVICE-HAL phase54: ICC 曲线在 x (Q16, 0..1) 的求值界;
 * 返回 0 恒等/不可求值 (全链面拒), 1 给 lo/hi Q16 界。
 * curv 表精确插值; gamma [x^3,x^0.25] 保守界; para 型
 * >=1 另乘斜率 (下界 0)。 */
static int uk_dv_exif_icc_curve_bounds(const uint8_t *mc,
                                      int64_t x,
                                      int64_t *lo, int64_t *hi) {
    if (x < 0) x = 0;
    if (x > (1 << 16)) x = 1 << 16;
    if (!memcmp(mc, "curv", 4)) {
        uint32_t cnt = uk_dv_exif_be32(mc + 8);
        if (!cnt) return 0; /* 恒等不计全链曲线 */
        if (cnt == 1) { /* gamma 保守界 */
            int64_t x2 = x * x / (1 << 16);
            *lo = x2 * x / (1 << 16);
            *hi = (int64_t)uk_dv_exif_isqrt64(
                      (uint64_t)uk_dv_exif_isqrt64(
                          (uint64_t)x << 16) << 16) + 256;
            if (*hi > (1 << 16)) *hi = 1 << 16;
            return 1;
        }
        { uint64_t pos = (uint64_t)x * (cnt - 1);
          uint32_t idx = (uint32_t)(pos >> 16);
          uint32_t rem = (uint32_t)(pos & 0xFFFF);
          uint32_t v0 = ((uint32_t)mc[12 + 2 * idx] << 8) |
                        mc[13 + 2 * idx];
          uint32_t v1 = idx + 1 < cnt ?
              ((uint32_t)mc[12 + 2 * (idx + 1)] << 8) |
              mc[13 + 2 * (idx + 1)] : v0;
          int64_t v = ((int64_t)v0 * ((1 << 16) - rem) +
                       (int64_t)v1 * rem) >> 16;
          *lo = *hi = v; return 1; }
    }
    { uint32_t fn = ((uint32_t)mc[8] << 8) | mc[9];
      int64_t a = fn >= 1 ?
          (int32_t)uk_dv_exif_be32(mc + 16) : (1 << 16);
      int64_t g_hi = (int64_t)uk_dv_exif_isqrt64(
          (uint64_t)uk_dv_exif_isqrt64(
              (uint64_t)x << 16) << 16) + 256;
      if (g_hi > (1 << 16)) g_hi = 1 << 16;
      *lo = 0;
      *hi = g_hi * a / (1 << 16);
      if (*hi > (2 << 16)) *hi = 2 << 16;
      return 1; }
}
/* DEVICE-HAL phase54: ICC 全链 B-矩阵-M-CLUT-A 复合
 * (先合 ext48 矩阵+M/CLUT 内线, 再查 B/A 在场可求值与
 * B 采样界、A 在 CLUT 输出值域上的求值界) */
static int uk_dv_exif_icc_full_chain_ok(uk_dv *d) {
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_matrix_curve_clut_interior_ok(d))
        return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[5]; const uint8_t *q;
        int k, t;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        for (k = 0; k < 5; k++)
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
        if (!offs[0] || !offs[4]) return 0; /* B/A 须在场 */
        for (t = 0; t < 2; t++) { /* B 采样界 */
            int64_t lo, hi;
            if (!uk_dv_exif_icc_curve_bounds(
                    q + offs[0], t ? 49152 : 16384, &lo, &hi))
                return 0; /* B 恒等不计全链 */
            if (lo < -(1 << 14) || hi > (5 << 14) || lo > hi)
                return 0; /* B 采样越界 */
        }
        { const uint8_t *c = q + offs[3];
          uint32_t in = q[8], out = q[9], prec = c[16];
          uint64_t entries = 1; uint32_t j, vmin = 0xFFFFFFFFu;
          uint32_t vmax = 0;
          int64_t lo_in, hi_in, a_lo, a_hi, t1, t2;
          for (k = 0; k < (int)in; k++) entries *= c[k];
          for (j = 0; j < entries * out; j++) {
              const uint8_t *vp = c + 20 + (size_t)j * prec;
              uint32_t v = prec == 1 ? vp[0] :
                  ((uint32_t)vp[0] << 8) | vp[1];
              if (v < vmin) vmin = v;
              if (v > vmax) vmax = v;
          }
          lo_in = prec == 1 ? (int64_t)vmin * (1 << 16) / 255
                            : (int64_t)vmin;
          hi_in = prec == 1 ? (int64_t)vmax * (1 << 16) / 255
                            : (int64_t)vmax;
          if (!uk_dv_exif_icc_curve_bounds(q + offs[4], lo_in,
                                           &a_lo, &t1) ||
              !uk_dv_exif_icc_curve_bounds(q + offs[4], hi_in,
                                           &t2, &a_hi))
              return 0; /* A 恒等不计全链 */
          if (a_lo < -(1 << 14) || a_hi > (5 << 14) ||
              a_lo > a_hi)
              return 0; /* A 全链输出越界 */
        }
    }
    return seen > 0;
}
/* DEVICE-HAL phase54: JIS 全域段不同字节覆盖下限
 * (先合 ext48 全域, 再查全域 ASCII/罗马段各 >=16 不同字节) */
static int uk_dv_exif_jis_roman_byte_coverage(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, mask = 0, distinct = 0;
    uint8_t seenb[256];
    int ascii_cov = 0, roman_cov = 0;
    if (!uk_dv_exif_jis_roman_full_byte_domain(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    while (i < len) {
        if (b[i] == 0x1B) {
            if (mask == 0x7F && distinct >= 16) {
                if (state == 0) ascii_cov = 1;
                else if (state == 2) roman_cov = 1;
            }
            mask = 0; distinct = 0; state = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 0 || state == 2) {
                uint8_t ch = b[i];
                if (!seenb[ch]) { seenb[ch] = 1; distinct++; }
                if (ch >= '0' && ch <= '9') mask |= 1;
                else if (ch >= 'A' && ch <= 'Z') mask |= 2;
                else if (ch >= 'a' && ch <= 'z') mask |= 4;
                else if (ch == 0x5C) mask |= 32;
                else if (ch == 0x7E) mask |= 64;
                else if (ch == ' ' ||
                         (state == 2 && ch == 0x09)) mask |= 16;
                else if (ch > 0x20 && ch < 0x7F) mask |= 8;
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    if (mask == 0x7F && distinct >= 16) {
        if (state == 0) ascii_cov = 1;
        else if (state == 2) roman_cov = 1;
    }
    return ascii_cov && roman_cov;
}
/* DEVICE-HAL phase54: 编码期双复合/全链/覆盖校验 */
static int uk_dv_exif_ext49_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_shot_af_coexist_named &&
        !uk_dv_exif_makernote_private_ok(d, 5))
        return 0;
    if (d->camera_exif_strict_icc_full_chain_composite &&
        !uk_dv_exif_icc_full_chain_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_roman_byte_coverage &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_roman_byte_coverage(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase55: ext50 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext50_clear_state(uk_dv *d) {
    d->camera_exif_ext50_set = 0;
    d->camera_exif_strict_makernote_sony_nikon_named_enum = 0;
    d->camera_exif_strict_icc_full_chain_pointwise = 0;
    d->camera_exif_strict_jis_roman_class_coverage = 0;
    d->camera_exif_ext50_frames = 0;
    d->camera_exif_ext50_rejected = 0;
}
/* DEVICE-HAL phase55: CLUT 多线性插值单点求值 (Q16 坐标/
 * 输出; 内线单调已由 ext48 执法, lo/hi 角点即区间界) */
static int64_t uk_dv_exif_icc_clut_eval(const uint8_t *c,
                                        uint32_t in, uint32_t out,
                                        uint32_t prec,
                                        const int64_t coord[4],
                                        uint32_t ch) {
    uint32_t idx[4], frac[4], corner, dd;
    int64_t acc = 0;
    for (dd = 0; dd < in; dd++) {
        int64_t x = coord[dd], pos;
        if (x < 0) x = 0;
        if (x > (1 << 16)) x = 1 << 16;
        pos = x * (int64_t)(c[dd] - 1);
        idx[dd] = (uint32_t)(pos >> 16);
        frac[dd] = (uint32_t)(pos & 0xFFFF);
        if (idx[dd] >= (uint32_t)c[dd] - 1) {
            idx[dd] = (uint32_t)c[dd] - 2; frac[dd] = 1 << 16;
        }
    }
    for (corner = 0; corner < (1u << in); corner++) {
        uint64_t entry = 0; const uint8_t *vp; uint32_t v;
        unsigned __int128 w = 1;
        int64_t vn;
        for (dd = 0; dd < in; dd++) {
            uint32_t at = idx[dd] + ((corner >> dd) & 1u);
            entry = entry * c[dd] + at;
            w *= (corner >> dd) & 1u ? frac[dd]
                                      : (uint32_t)(1 << 16) - frac[dd];
        }
        vp = c + 20 + (size_t)(entry * out + ch) * prec;
        v = prec == 1 ? vp[0] : ((uint32_t)vp[0] << 8) | vp[1];
        vn = prec == 1 ? (int64_t)v * (1 << 16) / 255 : (int64_t)v;
        acc += (int64_t)((w * (unsigned __int128)(uint64_t)vn) >>
                         (16 * in));
    }
    return acc;
}
/* DEVICE-HAL phase55: ICC 全链逐点采样 (先合 ext49 全链,
 * 再 t=0.25/0.5/0.75 逐级区间传播逐级点值界) */
static int uk_dv_exif_icc_full_chain_pointwise_ok(uk_dv *d) {
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_full_chain_ok(d)) return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[5]; const uint8_t *q;
        int k, t;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 3) return 0; /* 逐点面三通道口径 */
        for (k = 0; k < 5; k++)
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
        for (t = 0; t < 3; t++) {
            int64_t b_lo, b_hi, m_lo[4], m_hi[4];
            int64_t c_lo[4], c_hi[4];
            int row, col;
            uint32_t ch;
            if (!uk_dv_exif_icc_curve_bounds(
                    q + offs[0], (int64_t)(t + 1) << 14,
                    &b_lo, &b_hi))
                return 0;
            if (b_lo < 0 || b_hi > (1 << 16) || b_lo > b_hi)
                return 0; /* B 逐点界 [0,1] */
            for (row = 0; row < 3; row++) {
                int64_t y_lo = (int32_t)uk_dv_exif_be32(
                    q + offs[1] + (row * 4 + 3) * 4);
                int64_t y_hi = y_lo, t1, t2;
                for (col = 0; col < 3; col++) {
                    int64_t cf = (int32_t)uk_dv_exif_be32(
                        q + offs[1] + (row * 4 + col) * 4);
                    if (cf >= 0) {
                        y_lo += cf * b_lo / (1 << 16);
                        y_hi += cf * b_hi / (1 << 16);
                    } else {
                        y_lo += cf * b_hi / (1 << 16);
                        y_hi += cf * b_lo / (1 << 16);
                    }
                }
                if (y_lo < -(1 << 13) || y_hi > (9 << 13) ||
                    y_lo > y_hi)
                    return 0; /* 矩阵逐点界 [-0.125,1.125] */
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[2], y_lo, &m_lo[row], &t1) ||
                    !uk_dv_exif_icc_curve_bounds(
                        q + offs[2], y_hi, &t2, &m_hi[row]))
                    return 0;
                if (m_lo[row] < 0 || m_hi[row] > (1 << 16) ||
                    m_lo[row] > m_hi[row])
                    return 0; /* M 逐点界 [0,1] */
            }
            m_lo[3] = m_hi[3] = 0;
            for (ch = 0; ch < q[9]; ch++) {
                int64_t a_lo, a_hi, t1, t2;
                c_lo[ch] = uk_dv_exif_icc_clut_eval(
                    q + offs[3], q[8], q[9],
                    (q + offs[3])[16], m_lo, ch);
                c_hi[ch] = uk_dv_exif_icc_clut_eval(
                    q + offs[3], q[8], q[9],
                    (q + offs[3])[16], m_hi, ch);
                if (c_lo[ch] < 0 || c_hi[ch] > (1 << 16) ||
                    c_lo[ch] > c_hi[ch])
                    return 0; /* CLUT 逐点界 [0,1] */
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[4], c_lo[ch], &a_lo, &t1) ||
                    !uk_dv_exif_icc_curve_bounds(
                        q + offs[4], c_hi[ch], &t2, &a_hi))
                    return 0;
                if (a_lo < 0 || a_hi > (1 << 16) || a_lo > a_hi)
                    return 0; /* A 逐点界 [0,1] */
            }
        }
    }
    return seen > 0;
}
/* DEVICE-HAL phase55: JIS 全域段逐类不同字节覆盖下限
 * (先合 ext49 覆盖, 再查全域 ASCII/罗马段四类各 >=3) */
static int uk_dv_exif_jis_roman_class_coverage(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, mask = 0, distinct = 0;
    int cls_distinct[4] = {0, 0, 0, 0};
    uint8_t seenb[256];
    int ascii_cov = 0, roman_cov = 0;
    if (!uk_dv_exif_jis_roman_byte_coverage(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    for (;;) {
        if (i >= len || b[i] == 0x1B) {
            if (mask == 0x7F && distinct >= 16 &&
                cls_distinct[0] >= 3 && cls_distinct[1] >= 3 &&
                cls_distinct[2] >= 3 && cls_distinct[3] >= 3) {
                if (state == 0) ascii_cov = 1;
                else if (state == 2) roman_cov = 1;
            }
            if (i >= len) break;
            mask = 0; distinct = 0; state = 0;
            cls_distinct[0] = cls_distinct[1] = 0;
            cls_distinct[2] = cls_distinct[3] = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 0 || state == 2) {
                uint8_t ch = b[i]; int cls = -1;
                if (ch >= '0' && ch <= '9') { mask |= 1; cls = 0; }
                else if (ch >= 'A' && ch <= 'Z') {
                    mask |= 2; cls = 1;
                } else if (ch >= 'a' && ch <= 'z') {
                    mask |= 4; cls = 2;
                } else if (ch == 0x5C) mask |= 32;
                else if (ch == 0x7E) mask |= 64;
                else if (ch == ' ' ||
                         (state == 2 && ch == 0x09)) mask |= 16;
                else if (ch > 0x20 && ch < 0x7F) {
                    mask |= 8; cls = 3;
                }
                if (!seenb[ch]) {
                    seenb[ch] = 1; distinct++;
                    if (cls >= 0) cls_distinct[cls]++;
                }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return ascii_cov && roman_cov;
}
/* DEVICE-HAL phase55: 编码期 SonyNikon/逐点/逐类校验 */
static int uk_dv_exif_ext50_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_sony_nikon_named_enum &&
        !uk_dv_exif_makernote_private_ok(d, 6))
        return 0;
    if (d->camera_exif_strict_icc_full_chain_pointwise &&
        !uk_dv_exif_icc_full_chain_pointwise_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_roman_class_coverage &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_roman_class_coverage(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase56: ext51 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext51_clear_state(uk_dv *d) {
    d->camera_exif_ext51_set = 0;
    d->camera_exif_strict_makernote_other_named_enum = 0;
    d->camera_exif_strict_icc_full_chain_channel_points = 0;
    d->camera_exif_strict_jis_roman_class_coverage4 = 0;
    d->camera_exif_ext51_frames = 0;
    d->camera_exif_ext51_rejected = 0;
}
/* DEVICE-HAL phase56: ICC 全链逐通道异点采样 (先合 ext50
 * 逐点, 再异 t 排列逐级区间传播逐级点值界) */
static int uk_dv_exif_icc_channel_points_ok(uk_dv *d) {
    static const int perm[6][3] = {
        {0,1,2},{0,2,1},{1,0,2},{1,2,0},{2,0,1},{2,1,0}};
    static const int64_t pts[2][3] = {
        {1 << 14, 1 << 15, 3 << 14},
        {1 << 13, 1 << 15, 7 << 13}};
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_full_chain_pointwise_ok(d)) return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[5]; const uint8_t *q;
        int k, set, pi;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 3) return 0; /* 异点面三通道口径 */
        for (k = 0; k < 5; k++)
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
        for (set = 0; set < 2; set++)
        for (pi = 0; pi < 6; pi++) {
            int64_t b_lo[3], b_hi[3], m_lo[4], m_hi[4];
            int64_t c_lo[4], c_hi[4];
            int row, col;
            uint32_t ch;
            for (col = 0; col < 3; col++) {
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[0], pts[set][perm[pi][col]],
                        &b_lo[col], &b_hi[col]))
                    return 0;
                if (b_lo[col] < 0 || b_hi[col] > (1 << 16) ||
                    b_lo[col] > b_hi[col])
                    return 0; /* B 异点界 [0,1] */
            }
            for (row = 0; row < 3; row++) {
                int64_t y_lo = (int32_t)uk_dv_exif_be32(
                    q + offs[1] + (row * 4 + 3) * 4);
                int64_t y_hi = y_lo, t1, t2;
                for (col = 0; col < 3; col++) {
                    int64_t cf = (int32_t)uk_dv_exif_be32(
                        q + offs[1] + (row * 4 + col) * 4);
                    if (cf >= 0) {
                        y_lo += cf * b_lo[col] / (1 << 16);
                        y_hi += cf * b_hi[col] / (1 << 16);
                    } else {
                        y_lo += cf * b_hi[col] / (1 << 16);
                        y_hi += cf * b_lo[col] / (1 << 16);
                    }
                }
                if (y_lo < -(1 << 13) || y_hi > (9 << 13) ||
                    y_lo > y_hi)
                    return 0; /* 矩阵异点界 [-0.125,1.125] */
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[2], y_lo, &m_lo[row], &t1) ||
                    !uk_dv_exif_icc_curve_bounds(
                        q + offs[2], y_hi, &t2, &m_hi[row]))
                    return 0;
                if (m_lo[row] < 0 || m_hi[row] > (1 << 16) ||
                    m_lo[row] > m_hi[row])
                    return 0; /* M 异点界 [0,1] */
            }
            m_lo[3] = m_hi[3] = 0;
            for (ch = 0; ch < q[9]; ch++) {
                int64_t a_lo, a_hi, t1, t2;
                c_lo[ch] = uk_dv_exif_icc_clut_eval(
                    q + offs[3], q[8], q[9],
                    (q + offs[3])[16], m_lo, ch);
                c_hi[ch] = uk_dv_exif_icc_clut_eval(
                    q + offs[3], q[8], q[9],
                    (q + offs[3])[16], m_hi, ch);
                if (c_lo[ch] < 0 || c_hi[ch] > (1 << 16) ||
                    c_lo[ch] > c_hi[ch])
                    return 0; /* CLUT 异点界 [0,1] */
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[4], c_lo[ch], &a_lo, &t1) ||
                    !uk_dv_exif_icc_curve_bounds(
                        q + offs[4], c_hi[ch], &t2, &a_hi))
                    return 0;
                if (a_lo < 0 || a_hi > (1 << 16) || a_lo > a_hi)
                    return 0; /* A 异点界 [0,1] */
            }
        }
    }
    return seen > 0;
}
/* DEVICE-HAL phase56: JIS 全域段逐类覆盖四+空格/tab 账
 * (先合 ext50 逐类, 再查四类各 >=4 与空格/tab 在场) */
static int uk_dv_exif_jis_roman_class_coverage4(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, mask = 0, distinct = 0;
    int cls_distinct[4] = {0, 0, 0, 0};
    int seg_space = 0, seg_tab = 0;
    uint8_t seenb[256];
    int ascii_cov = 0, roman_cov = 0;
    if (!uk_dv_exif_jis_roman_class_coverage(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    for (;;) {
        if (i >= len || b[i] == 0x1B) {
            if (mask == 0x7F && distinct >= 16 &&
                cls_distinct[0] >= 4 && cls_distinct[1] >= 4 &&
                cls_distinct[2] >= 4 && cls_distinct[3] >= 4) {
                if (state == 0 && seg_space) ascii_cov = 1;
                else if (state == 2 && seg_space && seg_tab)
                    roman_cov = 1;
            }
            if (i >= len) break;
            mask = 0; distinct = 0; state = 0;
            seg_space = 0; seg_tab = 0;
            cls_distinct[0] = cls_distinct[1] = 0;
            cls_distinct[2] = cls_distinct[3] = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 0 || state == 2) {
                uint8_t ch = b[i]; int cls = -1;
                if (ch >= '0' && ch <= '9') { mask |= 1; cls = 0; }
                else if (ch >= 'A' && ch <= 'Z') {
                    mask |= 2; cls = 1;
                } else if (ch >= 'a' && ch <= 'z') {
                    mask |= 4; cls = 2;
                } else if (ch == 0x5C) mask |= 32;
                else if (ch == 0x7E) mask |= 64;
                else if (ch == ' ') { mask |= 16; seg_space = 1; }
                else if (state == 2 && ch == 0x09) {
                    mask |= 16; seg_tab = 1;
                } else if (ch > 0x20 && ch < 0x7F) {
                    mask |= 8; cls = 3;
                }
                if (!seenb[ch]) {
                    seenb[ch] = 1; distinct++;
                    if (cls >= 0) cls_distinct[cls]++;
                }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return ascii_cov && roman_cov;
}
/* DEVICE-HAL phase56: 编码期其余厂商/异点/逐类四校验 */
static int uk_dv_exif_ext51_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_enum &&
        !uk_dv_exif_makernote_private_ok(d, 7))
        return 0;
    if (d->camera_exif_strict_icc_full_chain_channel_points &&
        !uk_dv_exif_icc_channel_points_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_roman_class_coverage4 &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_roman_class_coverage4(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase57: ext52 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext52_clear_state(uk_dv *d) {
    d->camera_exif_ext52_set = 0;
    d->camera_exif_strict_makernote_other_named_unique = 0;
    d->camera_exif_strict_icc_full_chain_endpoint_points = 0;
    d->camera_exif_strict_jis_halfwidth_class_account = 0;
    d->camera_exif_ext52_frames = 0;
    d->camera_exif_ext52_rejected = 0;
}
/* DEVICE-HAL phase57: ICC 全链逐通道端点采样 (先合 ext51
 * 异点, 再 t 属于 {0,1} 八组合逐级区间传播逐级点值界) */
static int uk_dv_exif_icc_endpoint_points_ok(uk_dv *d) {
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_channel_points_ok(d)) return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[5]; const uint8_t *q;
        int k, combo;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 3) return 0; /* 端点面三通道口径 */
        for (k = 0; k < 5; k++)
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
        for (combo = 0; combo < 8; combo++) {
            int64_t b_lo[3], b_hi[3], m_lo[4], m_hi[4];
            int64_t c_lo[4], c_hi[4];
            int row, col;
            uint32_t ch;
            for (col = 0; col < 3; col++) {
                int64_t t = ((combo >> col) & 1) ? (1 << 16) : 0;
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[0], t, &b_lo[col], &b_hi[col]))
                    return 0;
                if (b_lo[col] < 0 || b_hi[col] > (1 << 16) ||
                    b_lo[col] > b_hi[col])
                    return 0; /* B 端点界 [0,1] */
            }
            for (row = 0; row < 3; row++) {
                int64_t y_lo = (int32_t)uk_dv_exif_be32(
                    q + offs[1] + (row * 4 + 3) * 4);
                int64_t y_hi = y_lo, t1, t2;
                for (col = 0; col < 3; col++) {
                    int64_t cf = (int32_t)uk_dv_exif_be32(
                        q + offs[1] + (row * 4 + col) * 4);
                    if (cf >= 0) {
                        y_lo += cf * b_lo[col] / (1 << 16);
                        y_hi += cf * b_hi[col] / (1 << 16);
                    } else {
                        y_lo += cf * b_hi[col] / (1 << 16);
                        y_hi += cf * b_lo[col] / (1 << 16);
                    }
                }
                if (y_lo < -(1 << 13) || y_hi > (9 << 13) ||
                    y_lo > y_hi)
                    return 0; /* 矩阵端点界 [-0.125,1.125] */
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[2], y_lo, &m_lo[row], &t1) ||
                    !uk_dv_exif_icc_curve_bounds(
                        q + offs[2], y_hi, &t2, &m_hi[row]))
                    return 0;
                if (m_lo[row] < 0 || m_hi[row] > (1 << 16) ||
                    m_lo[row] > m_hi[row])
                    return 0; /* M 端点界 [0,1] */
            }
            m_lo[3] = m_hi[3] = 0;
            for (ch = 0; ch < q[9]; ch++) {
                int64_t a_lo, a_hi, t1, t2;
                c_lo[ch] = uk_dv_exif_icc_clut_eval(
                    q + offs[3], q[8], q[9],
                    (q + offs[3])[16], m_lo, ch);
                c_hi[ch] = uk_dv_exif_icc_clut_eval(
                    q + offs[3], q[8], q[9],
                    (q + offs[3])[16], m_hi, ch);
                if (c_lo[ch] < 0 || c_hi[ch] > (1 << 16) ||
                    c_lo[ch] > c_hi[ch])
                    return 0; /* CLUT 端点界 [0,1] */
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[4], c_lo[ch], &a_lo, &t1) ||
                    !uk_dv_exif_icc_curve_bounds(
                        q + offs[4], c_hi[ch], &t2, &a_hi))
                    return 0;
                if (a_lo < 0 || a_hi > (1 << 16) || a_lo > a_hi)
                    return 0; /* A 端点界 [0,1] */
            }
        }
    }
    return seen > 0;
}
/* DEVICE-HAL phase57: JIS 半角段类账 (先合 ext51 逐类四,
 * 再查 ESC(I 半角片假名段不同字节 >=4 且数字/大写/标点
 * 三类同在场, 段以转义收尾; 64B 评论上限内逐类五双段
 * 不可达, 故取半角段逐类账面) */
static int uk_dv_exif_jis_halfwidth_class_account(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, distinct = 0;
    int cls_mask = 0;
    uint8_t seenb[256];
    if (!uk_dv_exif_jis_roman_class_coverage4(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    while (i < len) {
        if (b[i] == 0x1B) {
            if (state == 3 && distinct >= 4 &&
                cls_mask == 0x7)
                return 1; /* 半角段类账成立 */
            state = 0; distinct = 0; cls_mask = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 3) {
                uint8_t ch = b[i];
                if (ch < 0x21 || ch > 0x5F) return 0;
                if (ch >= '0' && ch <= '9') cls_mask |= 1;
                else if (ch >= 'A' && ch <= 'Z') cls_mask |= 2;
                else cls_mask |= 4; /* 标点类 */
                if (!seenb[ch]) { seenb[ch] = 1; distinct++; }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return 0; /* 半角段未以转义收尾不计 */
}
/* DEVICE-HAL phase57: 编码期命名唯一/端点/半角类账校验 */
static int uk_dv_exif_ext52_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_unique &&
        !uk_dv_exif_makernote_private_ok(d, 8))
        return 0;
    if (d->camera_exif_strict_icc_full_chain_endpoint_points &&
        !uk_dv_exif_icc_endpoint_points_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_class_account &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_class_account(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase58: ext53 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext53_clear_state(uk_dv *d) {
    d->camera_exif_ext53_set = 0;
    d->camera_exif_strict_makernote_other_named_tag_order = 0;
    d->camera_exif_strict_icc_four_channel_points = 0;
    d->camera_exif_strict_jis_halfwidth_class_account2 = 0;
    d->camera_exif_ext53_frames = 0;
    d->camera_exif_ext53_rejected = 0;
}
/* DEVICE-HAL phase58: ICC 四通道异点/端点采样 (先合 ext49
 * 全链, 再输入通道恰 4 逐通道异 t 旋转四组与端点十六组合
 * 逐级区间传播; 矩阵取前三通道, 第四通道 B 界后同经 M
 * 曲线为 CLUT 第四坐标, CLUT 四维多线性) */
static int uk_dv_exif_icc_four_channel_points_ok(uk_dv *d) {
    static const int64_t pts[4] = {
        1 << 13, 3 << 13, 5 << 13, 7 << 13};
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_full_chain_ok(d)) return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[5]; const uint8_t *q;
        int k, combo;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 4 || q[9] < 3 || q[9] > 4)
            return 0; /* 四通道面通道口径 */
        for (k = 0; k < 5; k++)
            offs[k] = uk_dv_exif_be32(q + 12 + k * 4);
        /* combo 0..15 端点 {0,1}^4; 16..19 异 t 旋转 */
        for (combo = 0; combo < 20; combo++) {
            int64_t b_lo[4], b_hi[4], m_lo[4], m_hi[4];
            int64_t c_lo[4], c_hi[4];
            int row, col;
            uint32_t ch;
            for (col = 0; col < 4; col++) {
                int64_t t = combo < 16
                    ? (((combo >> col) & 1) ? (1 << 16) : 0)
                    : pts[(col + combo - 16) & 3];
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[0], t, &b_lo[col], &b_hi[col]))
                    return 0;
                if (b_lo[col] < 0 || b_hi[col] > (1 << 16) ||
                    b_lo[col] > b_hi[col])
                    return 0; /* B 四通道界 [0,1] */
            }
            for (row = 0; row < 3; row++) {
                int64_t y_lo = (int32_t)uk_dv_exif_be32(
                    q + offs[1] + (row * 4 + 3) * 4);
                int64_t y_hi = y_lo, t1, t2;
                for (col = 0; col < 3; col++) {
                    int64_t cf = (int32_t)uk_dv_exif_be32(
                        q + offs[1] + (row * 4 + col) * 4);
                    if (cf >= 0) {
                        y_lo += cf * b_lo[col] / (1 << 16);
                        y_hi += cf * b_hi[col] / (1 << 16);
                    } else {
                        y_lo += cf * b_hi[col] / (1 << 16);
                        y_hi += cf * b_lo[col] / (1 << 16);
                    }
                }
                if (y_lo < -(1 << 13) || y_hi > (9 << 13) ||
                    y_lo > y_hi)
                    return 0; /* 矩阵四通道界 [-0.125,1.125] */
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[2], y_lo, &m_lo[row], &t1) ||
                    !uk_dv_exif_icc_curve_bounds(
                        q + offs[2], y_hi, &t2, &m_hi[row]))
                    return 0;
                if (m_lo[row] < 0 || m_hi[row] > (1 << 16) ||
                    m_lo[row] > m_hi[row])
                    return 0; /* M 四通道界 [0,1] */
            }
            { int64_t t1, t2; /* 第四通道同经 M 曲线 */
              if (!uk_dv_exif_icc_curve_bounds(
                      q + offs[2], b_lo[3], &m_lo[3], &t1) ||
                  !uk_dv_exif_icc_curve_bounds(
                      q + offs[2], b_hi[3], &t2, &m_hi[3]))
                  return 0;
              if (m_lo[3] < 0 || m_hi[3] > (1 << 16) ||
                  m_lo[3] > m_hi[3])
                  return 0; /* M 第四坐标界 [0,1] */ }
            for (ch = 0; ch < q[9]; ch++) {
                int64_t a_lo, a_hi, t1, t2;
                c_lo[ch] = uk_dv_exif_icc_clut_eval(
                    q + offs[3], q[8], q[9],
                    (q + offs[3])[16], m_lo, ch);
                c_hi[ch] = uk_dv_exif_icc_clut_eval(
                    q + offs[3], q[8], q[9],
                    (q + offs[3])[16], m_hi, ch);
                if (c_lo[ch] < 0 || c_hi[ch] > (1 << 16) ||
                    c_lo[ch] > c_hi[ch])
                    return 0; /* CLUT 四通道界 [0,1] */
                if (!uk_dv_exif_icc_curve_bounds(
                        q + offs[4], c_lo[ch], &a_lo, &t1) ||
                    !uk_dv_exif_icc_curve_bounds(
                        q + offs[4], c_hi[ch], &t2, &a_hi))
                    return 0;
                if (a_lo < 0 || a_hi > (1 << 16) || a_lo > a_hi)
                    return 0; /* A 四通道界 [0,1] */
            }
        }
    }
    return seen > 0;
}
/* DEVICE-HAL phase58: JIS 半角段类账二 (先合 ext52 类账,
 * 再查 ESC(I 半角段不同字节 >=6 且数字/大写/标点三类
 * 不同字节各 >=2, 段以转义收尾) */
static int uk_dv_exif_jis_halfwidth_class_account2(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, distinct = 0;
    int cls_distinct[3] = {0, 0, 0};
    uint8_t seenb[256];
    if (!uk_dv_exif_jis_halfwidth_class_account(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    while (i < len) {
        if (b[i] == 0x1B) {
            if (state == 3 && distinct >= 6 &&
                cls_distinct[0] >= 2 && cls_distinct[1] >= 2 &&
                cls_distinct[2] >= 2)
                return 1; /* 半角段类账二成立 */
            state = 0; distinct = 0;
            cls_distinct[0] = cls_distinct[1] =
                cls_distinct[2] = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 3) {
                uint8_t ch = b[i]; int cls;
                if (ch < 0x21 || ch > 0x5F) return 0;
                if (ch >= '0' && ch <= '9') cls = 0;
                else if (ch >= 'A' && ch <= 'Z') cls = 1;
                else cls = 2; /* 标点类 */
                if (!seenb[ch]) {
                    seenb[ch] = 1; distinct++;
                    cls_distinct[cls]++;
                }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return 0; /* 半角段未以转义收尾不计 */
}
/* DEVICE-HAL phase58: 编码期 tag升序/四通道/半角类账二校验 */
static int uk_dv_exif_ext53_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_tag_order &&
        !uk_dv_exif_makernote_private_ok(d, 9))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_points &&
        !uk_dv_exif_icc_four_channel_points_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_class_account2 &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_class_account2(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase59: ext54 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext54_clear_state(uk_dv *d) {
    d->camera_exif_ext54_set = 0;
    d->camera_exif_strict_makernote_other_named_value_order = 0;
    d->camera_exif_strict_icc_four_channel_output_points = 0;
    d->camera_exif_strict_jis_halfwidth_class_account3 = 0;
    d->camera_exif_ext54_frames = 0;
    d->camera_exif_ext54_rejected = 0;
}
/* DEVICE-HAL phase59: ICC 四通道输出 A 逐通道异点 (先合
 * ext53 四通道, 再输出通道恰 4 且 A 曲线逐输出通道异 t
 * 旋转求值界 [0,1]) */
static int uk_dv_exif_icc_four_channel_output_points_ok(uk_dv *d) {
    static const int64_t pts[4] = {
        1 << 13, 3 << 13, 5 << 13, 7 << 13};
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_four_channel_points_ok(d)) return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, aoff; const uint8_t *q;
        int combo; uint32_t ch;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 4 || q[9] != 4)
            return 0; /* 四通道输出面通道口径 */
        aoff = uk_dv_exif_be32(q + 28);
        for (ch = 0; ch < 4; ch++)
            for (combo = 0; combo < 4; combo++) {
                int64_t a_lo, a_hi;
                if (!uk_dv_exif_icc_curve_bounds(
                        q + aoff, pts[(ch + combo) & 3],
                        &a_lo, &a_hi))
                    return 0;
                if (a_lo < 0 || a_hi > (1 << 16) || a_lo > a_hi)
                    return 0; /* A 逐输出通道界 [0,1] */
            }
    }
    return seen > 0;
}
/* DEVICE-HAL phase59: JIS 半角段类账三 (先合 ext53 类账二,
 * 再查 ESC(I 半角段不同字节 >=8 且数字/大写/标点三类
 * 不同字节各 >=2, 段以转义收尾) */
static int uk_dv_exif_jis_halfwidth_class_account3(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, distinct = 0;
    int cls_distinct[3] = {0, 0, 0};
    uint8_t seenb[256];
    if (!uk_dv_exif_jis_halfwidth_class_account2(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    while (i < len) {
        if (b[i] == 0x1B) {
            if (state == 3 && distinct >= 8 &&
                cls_distinct[0] >= 2 && cls_distinct[1] >= 2 &&
                cls_distinct[2] >= 2)
                return 1; /* 半角段类账三成立 */
            state = 0; distinct = 0;
            cls_distinct[0] = cls_distinct[1] =
                cls_distinct[2] = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 3) {
                uint8_t ch = b[i]; int cls;
                if (ch < 0x21 || ch > 0x5F) return 0;
                if (ch >= '0' && ch <= '9') cls = 0;
                else if (ch >= 'A' && ch <= 'Z') cls = 1;
                else cls = 2; /* 标点类 */
                if (!seenb[ch]) {
                    seenb[ch] = 1; distinct++;
                    cls_distinct[cls]++;
                }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return 0; /* 半角段未以转义收尾不计 */
}
/* DEVICE-HAL phase59: 编码期值序/四通道输出/半角类账三校验 */
static int uk_dv_exif_ext54_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_value_order &&
        !uk_dv_exif_makernote_private_ok(d, 10))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_output_points &&
        !uk_dv_exif_icc_four_channel_output_points_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_class_account3 &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_class_account3(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase60: ext55 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext55_clear_state(uk_dv *d) {
    d->camera_exif_ext55_set = 0;
    d->camera_exif_strict_makernote_other_named_value_strict_order = 0;
    d->camera_exif_strict_icc_four_channel_input_points = 0;
    d->camera_exif_strict_jis_halfwidth_range_endpoints = 0;
    d->camera_exif_ext55_frames = 0;
    d->camera_exif_ext55_rejected = 0;
}
/* DEVICE-HAL phase60: ICC 四通道 B 逐输入异点 (先合
 * ext54 四通道输出, 再 B 曲线逐输入通道异 t 旋转求值
 * 界 [0,1] 且界宽 <=1/4) */
static int uk_dv_exif_icc_four_channel_input_points_ok(uk_dv *d) {
    static const int64_t pts[4] = {
        1 << 13, 3 << 13, 5 << 13, 7 << 13};
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_four_channel_output_points_ok(d))
        return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, boff; const uint8_t *q;
        int combo; uint32_t ch;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 4 || q[9] != 4)
            return 0; /* 四通道输入面通道口径 */
        boff = uk_dv_exif_be32(q + 12);
        if (!boff) return 0; /* B 须在场 */
        for (ch = 0; ch < 4; ch++)
            for (combo = 0; combo < 4; combo++) {
                int64_t b_lo, b_hi;
                if (!uk_dv_exif_icc_curve_bounds(
                        q + boff, pts[(ch + combo) & 3],
                        &b_lo, &b_hi))
                    return 0;
                if (b_lo < 0 || b_hi > (1 << 16) ||
                    b_lo > b_hi || b_hi - b_lo > (1 << 14))
                    return 0; /* B 逐输入通道界/界宽 */
            }
    }
    return seen > 0;
}
/* DEVICE-HAL phase60: JIS 半角段端点 (先合 ext54 类账三,
 * 再查成立类账三的 ESC(I 半角段同含 0x21 与 0x5F) */
static int uk_dv_exif_jis_halfwidth_range_endpoints(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, distinct = 0;
    int cls_distinct[3] = {0, 0, 0};
    int has_lo = 0, has_hi = 0;
    uint8_t seenb[256];
    if (!uk_dv_exif_jis_halfwidth_class_account3(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    while (i < len) {
        if (b[i] == 0x1B) {
            if (state == 3 && distinct >= 8 &&
                cls_distinct[0] >= 2 && cls_distinct[1] >= 2 &&
                cls_distinct[2] >= 2 && has_lo && has_hi)
                return 1; /* 半角段端点成立 */
            state = 0; distinct = 0;
            cls_distinct[0] = cls_distinct[1] =
                cls_distinct[2] = 0;
            has_lo = has_hi = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 3) {
                uint8_t ch = b[i]; int cls;
                if (ch < 0x21 || ch > 0x5F) return 0;
                if (ch == 0x21) has_lo = 1;
                if (ch == 0x5F) has_hi = 1;
                if (ch >= '0' && ch <= '9') cls = 0;
                else if (ch >= 'A' && ch <= 'Z') cls = 1;
                else cls = 2; /* 标点类 */
                if (!seenb[ch]) {
                    seenb[ch] = 1; distinct++;
                    cls_distinct[cls]++;
                }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return 0; /* 半角段未以转义收尾不计 */
}
/* DEVICE-HAL phase60: 编码期值严格递增/四通道输入/半角端点校验 */
static int uk_dv_exif_ext55_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_value_strict_order &&
        !uk_dv_exif_makernote_private_ok(d, 11))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_input_points &&
        !uk_dv_exif_icc_four_channel_input_points_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_range_endpoints &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_range_endpoints(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase61: ext56 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext56_clear_state(uk_dv *d) {
    d->camera_exif_ext56_set = 0;
    d->camera_exif_strict_makernote_other_named_value_step = 0;
    d->camera_exif_strict_icc_four_channel_m_points = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_order = 0;
    d->camera_exif_ext56_frames = 0;
    d->camera_exif_ext56_rejected = 0;
}
/* DEVICE-HAL phase61: ICC 四通道 M 逐通道异点 (先合
 * ext55 四通道输入, 再 M 曲线逐通道异 t 旋转求值
 * 界 [0,1] 且界宽 <=1/4) */
static int uk_dv_exif_icc_four_channel_m_points_ok(uk_dv *d) {
    static const int64_t pts[4] = {
        1 << 13, 3 << 13, 5 << 13, 7 << 13};
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_four_channel_input_points_ok(d))
        return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, moff; const uint8_t *q;
        int combo; uint32_t ch;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 4 || q[9] != 4)
            return 0; /* 四通道 M 面通道口径 */
        moff = uk_dv_exif_be32(q + 20);
        if (!moff) return 0; /* M 须在场 */
        for (ch = 0; ch < 4; ch++)
            for (combo = 0; combo < 4; combo++) {
                int64_t m_lo, m_hi;
                if (!uk_dv_exif_icc_curve_bounds(
                        q + moff, pts[(ch + combo) & 3],
                        &m_lo, &m_hi))
                    return 0;
                if (m_lo < 0 || m_hi > (1 << 16) ||
                    m_lo > m_hi || m_hi - m_lo > (1 << 14))
                    return 0; /* M 逐通道界/界宽 */
            }
    }
    return seen > 0;
}
/* DEVICE-HAL phase61: JIS 半角段端点序 (先合 ext55 端点,
 * 再查成立端点的 ESC(I 半角段首个 0x21 在首个 0x5F 前) */
static int uk_dv_exif_jis_halfwidth_endpoint_order(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, distinct = 0;
    int cls_distinct[3] = {0, 0, 0};
    int pos_lo = -1, pos_hi = -1, seg_pos = 0;
    uint8_t seenb[256];
    if (!uk_dv_exif_jis_halfwidth_range_endpoints(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    while (i < len) {
        if (b[i] == 0x1B) {
            if (state == 3 && distinct >= 8 &&
                cls_distinct[0] >= 2 && cls_distinct[1] >= 2 &&
                cls_distinct[2] >= 2 && pos_lo >= 0 &&
                pos_hi >= 0 && pos_lo < pos_hi)
                return 1; /* 半角段端点序成立 */
            state = 0; distinct = 0;
            cls_distinct[0] = cls_distinct[1] =
                cls_distinct[2] = 0;
            pos_lo = pos_hi = -1; seg_pos = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 3) {
                uint8_t ch = b[i]; int cls;
                if (ch < 0x21 || ch > 0x5F) return 0;
                if (ch == 0x21 && pos_lo < 0) pos_lo = seg_pos;
                if (ch == 0x5F && pos_hi < 0) pos_hi = seg_pos;
                seg_pos++;
                if (ch >= '0' && ch <= '9') cls = 0;
                else if (ch >= 'A' && ch <= 'Z') cls = 1;
                else cls = 2; /* 标点类 */
                if (!seenb[ch]) {
                    seenb[ch] = 1; distinct++;
                    cls_distinct[cls]++;
                }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return 0; /* 半角段未以转义收尾不计 */
}
/* DEVICE-HAL phase61: 编码期值步长/四通道M/半角端点序校验 */
static int uk_dv_exif_ext56_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_value_step &&
        !uk_dv_exif_makernote_private_ok(d, 12))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_m_points &&
        !uk_dv_exif_icc_four_channel_m_points_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_order &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_order(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase62: ext57 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext57_clear_state(uk_dv *d) {
    d->camera_exif_ext57_set = 0;
    d->camera_exif_strict_makernote_other_named_value_step_bound = 0;
    d->camera_exif_strict_icc_four_channel_a_points = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_span = 0;
    d->camera_exif_ext57_frames = 0;
    d->camera_exif_ext57_rejected = 0;
}
/* DEVICE-HAL phase62: ICC 四通道 A 逐通道异点 (先合
 * ext56 四通道 M, 再 A 曲线逐通道异 t 旋转求值
 * 界 [0,1] 且界宽 <=1/4) */
static int uk_dv_exif_icc_four_channel_a_points_ok(uk_dv *d) {
    static const int64_t pts[4] = {
        1 << 13, 3 << 13, 5 << 13, 7 << 13};
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_four_channel_m_points_ok(d))
        return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, aoff; const uint8_t *q;
        int combo; uint32_t ch;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 4 || q[9] != 4)
            return 0; /* 四通道 A 面通道口径 */
        aoff = uk_dv_exif_be32(q + 28);
        if (!aoff) return 0; /* A 须在场 */
        for (ch = 0; ch < 4; ch++)
            for (combo = 0; combo < 4; combo++) {
                int64_t a_lo, a_hi;
                if (!uk_dv_exif_icc_curve_bounds(
                        q + aoff, pts[(ch + combo) & 3],
                        &a_lo, &a_hi))
                    return 0;
                if (a_lo < 0 || a_hi > (1 << 16) ||
                    a_lo > a_hi || a_hi - a_lo > (1 << 14))
                    return 0; /* A 逐通道界/界宽 */
            }
    }
    return seen > 0;
}
/* DEVICE-HAL phase62: JIS 半角段端点间距 (先合 ext56
 * 端点序, 再查成立段首个 0x5F 与首个 0x21 间距 <=6) */
static int uk_dv_exif_jis_halfwidth_endpoint_span(
        const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int state = 0, distinct = 0;
    int cls_distinct[3] = {0, 0, 0};
    int pos_lo = -1, pos_hi = -1, seg_pos = 0;
    uint8_t seenb[256];
    if (!uk_dv_exif_jis_halfwidth_endpoint_order(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    while (i < len) {
        if (b[i] == 0x1B) {
            if (state == 3 && distinct >= 8 &&
                cls_distinct[0] >= 2 && cls_distinct[1] >= 2 &&
                cls_distinct[2] >= 2 && pos_lo >= 0 &&
                pos_hi >= 0 && pos_lo < pos_hi &&
                pos_hi - pos_lo <= 6)
                return 1; /* 半角段端点间距成立 */
            state = 0; distinct = 0;
            cls_distinct[0] = cls_distinct[1] =
                cls_distinct[2] = 0;
            pos_lo = pos_hi = -1; seg_pos = 0;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 3) {
                uint8_t ch = b[i]; int cls;
                if (ch < 0x21 || ch > 0x5F) return 0;
                if (ch == 0x21 && pos_lo < 0) pos_lo = seg_pos;
                if (ch == 0x5F && pos_hi < 0) pos_hi = seg_pos;
                seg_pos++;
                if (ch >= '0' && ch <= '9') cls = 0;
                else if (ch >= 'A' && ch <= 'Z') cls = 1;
                else cls = 2; /* 标点类 */
                if (!seenb[ch]) {
                    seenb[ch] = 1; distinct++;
                    cls_distinct[cls]++;
                }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return 0; /* 半角段未以转义收尾不计 */
}
/* DEVICE-HAL phase62: 编码期步长上界/四通道A/半角端点间距校验 */
static int uk_dv_exif_ext57_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_value_step_bound &&
        !uk_dv_exif_makernote_private_ok(d, 13))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_a_points &&
        !uk_dv_exif_icc_four_channel_a_points_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_span &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_span(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase63: ext58 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext58_clear_state(uk_dv *d) {
    d->camera_exif_ext58_set = 0;
    d->camera_exif_strict_makernote_other_named_value_step_exact = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_tight = 0;
    d->camera_exif_ext58_frames = 0;
    d->camera_exif_ext58_rejected = 0;
}
/* DEVICE-HAL phase63: ICC 四通道曲线界宽联动 (先合
 * ext57 四通道 A, 再逐通道异 t 旋转 B+M+A 三曲线
 * 求值界宽和 <=1/4) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        uk_dv *d, int64_t limit) {
    static const int64_t pts[4] = {
        1 << 13, 3 << 13, 5 << 13, 7 << 13};
    const uint8_t *p; uint32_t count, i;
    int seen = 0;
    if (!uk_dv_exif_icc_four_channel_a_points_ok(d))
        return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[3]; const uint8_t *q;
        int combo, k; uint32_t ch;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        if (q[8] != 4 || q[9] != 4)
            return 0; /* 四通道联动面通道口径 */
        offs[0] = uk_dv_exif_be32(q + 12); /* B */
        offs[1] = uk_dv_exif_be32(q + 20); /* M */
        offs[2] = uk_dv_exif_be32(q + 28); /* A */
        if (!offs[0] || !offs[1] || !offs[2])
            return 0; /* B/M/A 须在场 */
        for (ch = 0; ch < 4; ch++)
            for (combo = 0; combo < 4; combo++) {
                int64_t width_sum = 0;
                for (k = 0; k < 3; k++) {
                    int64_t lo, hi;
                    if (!uk_dv_exif_icc_curve_bounds(
                            q + offs[k],
                            pts[(ch + combo) & 3],
                            &lo, &hi))
                        return 0;
                    if (lo < 0 || hi > (1 << 16) || lo > hi)
                        return 0; /* 逐曲线界 [0,1] */
                    width_sum += hi - lo;
                }
                if (width_sum > limit)
                    return 0; /* B+M+A 界宽联动和超限 */
            }
    }
    return seen > 0;
}
static int uk_dv_exif_icc_four_channel_curve_width_linkage_ok(
        uk_dv *d) {
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 14); /* phase63 界宽联动和 <=1/4 */
}
/* DEVICE-HAL phase64: ICC 四通道曲线界宽联动和收紧
 * (先合 ext58 界宽联动, 再 B+M+A 界宽和 <=1/8) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_eighth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 13);
}
/* DEVICE-HAL phase65: ICC 四通道曲线界宽联动和再收紧
 * (先合 ext59 界宽联动收紧, 再 B+M+A 界宽和 <=1/16) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_sixteenth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_eighth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 12);
}
/* DEVICE-HAL phase66: ICC 四通道曲线界宽联动和再再收紧
 * (先合 ext60 界宽联动再收紧, 再 B+M+A 界宽和 <=1/32) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_thirty_second_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_sixteenth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 11);
}
/* DEVICE-HAL phase67: ICC 四通道曲线界宽联动和再再再收紧
 * (先合 ext61 界宽联动再再收紧, 再 B+M+A 界宽和 <=1/64) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_sixty_fourth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_thirty_second_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 10);
}
/* DEVICE-HAL phase68: ICC 四通道曲线界宽联动和再再再再收紧
 * (先合 ext62 界宽联动再再再收紧, 再 B+M+A 界宽和 <=1/128) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_one_twenty_eighth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_sixty_fourth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 9);
}
/* DEVICE-HAL phase69: ICC 四通道曲线界宽联动和再再再再再收紧
 * (先合 ext63 界宽联动再再再再收紧, 再 B+M+A 界宽和 <=1/256) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_one_twenty_eighth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 8);
}
/* DEVICE-HAL phase70: ICC 四通道曲线界宽联动和再再再再再再收紧
 * (先合 ext64 界宽联动再再再再再收紧, 再 B+M+A 界宽和 <=1/512) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_five_hundred_twelfth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 7);
}
/* DEVICE-HAL phase71: ICC 四通道曲线界宽联动和再再再再再再再收紧
 * (先合 ext65 界宽联动再再再再再再收紧, 再 B+M+A 界宽和 <=1/1024) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_five_hundred_twelfth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 6);
}
/* DEVICE-HAL phase72: ICC 四通道曲线界宽联动和再再再再再再再再收紧
 * (先合 ext66 界宽联动再再再再再再再收紧, 再 B+M+A 界宽和 <=1/2048) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 5);
}
/* DEVICE-HAL phase73: ICC 四通道曲线界宽联动和再再再再再再再再收紧
 * (先合 ext67 界宽联动再再再再再再再收紧, 再 B+M+A 界宽和 <=1/4096) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 4);
}
/* DEVICE-HAL phase74: ICC four-channel curve width linkage
 * tightened again (first ext68, then B+M+A sum <=1/8192) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 3);
}
/* DEVICE-HAL phase75: ICC four-channel curve width linkage
 * tightened again (first ext69, then B+M+A sum <=1/16384) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 2);
}
/* DEVICE-HAL phase76: ICC four-channel curve width linkage
 * tightened again (first ext70, then B+M+A sum <=1/32768) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1 << 1);
}
/* DEVICE-HAL phase77: ICC four-channel curve width linkage
 * tightened again (first ext71, then B+M+A sum <=1/65536) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 1);
}
/* DEVICE-HAL phase78: ICC four-channel curve width linkage
 * exactly zero (first ext72 <=1/65536, then B+M+A sum <=0;
 * A para parameter 2 single width exactly 1 rejected) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_zero_ok(
        uk_dv *d) {
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth_ok(d))
        return 0;
    return uk_dv_exif_icc_four_channel_curve_width_linkage_limit_ok(
        d, 0);
}
/* DEVICE-HAL phase79: ICC four-channel curve width linkage
 * exactly zero and B/M/A curves all curv type (first ext73
 * width zero; para parameter 1 single-curve faces have
 * width zero but are rejected here) */
static int uk_dv_exif_icc_four_channel_curve_width_linkage_zero_curv_only_ok(
        uk_dv *d) {
    const uint8_t *p; uint32_t count, i; int seen = 0;
    if (!uk_dv_exif_icc_four_channel_curve_width_linkage_zero_ok(d))
        return 0;
    p = d->camera_exif_intercolor_profile;
    count = uk_dv_exif_be32(p + 128);
    for (i = 0; i < count; i++) {
        const uint8_t *e = p + 132 + i * 12;
        uint32_t off, offs[3]; const uint8_t *q; int k;
        if (memcmp(e, "A2B0", 4) && memcmp(e, "B2A0", 4))
            continue;
        off = uk_dv_exif_be32(e + 4);
        q = p + off;
        if (memcmp(q, "mAB ", 4) && memcmp(q, "mBA ", 4))
            continue;
        seen++;
        offs[0] = uk_dv_exif_be32(q + 12);
        offs[1] = uk_dv_exif_be32(q + 20);
        offs[2] = uk_dv_exif_be32(q + 28);
        for (k = 0; k < 3; k++)
            if (!offs[k] || memcmp(q + offs[k], "curv", 4))
                return 0;
    }
    return seen > 0;
}
/* DEVICE-HAL phase63: JIS 半角段端点间距收紧 (先合 ext57
 * 端点间距, 再查成立段首个 0x5F 与首个 0x21 间距 <=5) */
static int uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        const uint8_t *b, uint32_t len, int max_span, int lead) {
    uint32_t i = 0; int state = 0, distinct = 0;
    int cls_distinct[3] = {0, 0, 0};
    int cls_first[3] = {-1, -1, -1}; /* phase75 类首现序 */
    int cls_last[3] = {-1, -1, -1}; /* phase76 类尾现序 */
    int cls_runs = 0, cls_prev = -1; /* phase77 类段数 */
    int cls_run_len = 0; /* phase78 末类段长 */
    int cls_first_run_len = 0; /* phase79 首类段长 */
    int pos_lo = -1, pos_hi = -1, seg_pos = 0;
    int seg_prev = -1, seg_last = -1; /* phase69 段尾对账 */
    uint8_t seenb[256];
    if (!uk_dv_exif_jis_halfwidth_endpoint_span(b, len))
        return 0;
    memset(seenb, 0, sizeof(seenb));
    while (i < len) {
        if (b[i] == 0x1B) {
            if (state == 3 && distinct >= 8 &&
                cls_distinct[0] >= 2 && cls_distinct[1] >= 2 &&
                cls_distinct[2] >= 2 && pos_lo >= 0 &&
                pos_hi >= 0 && pos_lo < pos_hi &&
                pos_hi - pos_lo <= max_span &&
                (!lead || pos_lo == 0) &&
                ((lead != 2 && lead != 3) ||
                 cls_distinct[1] >= 3) &&
                (lead != 3 || cls_distinct[0] >= 3) &&
                (lead != 4 || cls_distinct[2] >= 3) &&
                (lead != 5 || (distinct == 8 &&
                               cls_distinct[2] == 3)) &&
                (lead != 6 || (distinct == 8 &&
                               cls_distinct[2] == 3 &&
                               cls_distinct[1] == 3 &&
                               cls_distinct[0] == 2)) &&
                (lead != 7 || (distinct == 8 &&
                               cls_distinct[2] == 3 &&
                               cls_distinct[1] == 2 &&
                               cls_distinct[0] == 3)) &&
                (lead != 8 || (distinct == 8 &&
                               cls_distinct[2] == 3 &&
                               cls_distinct[1] == 2 &&
                               cls_distinct[0] == 3 &&
                               cls_first[2] >= 0 &&
                               cls_first[2] < cls_first[0] &&
                               cls_first[0] < cls_first[1])) &&
                (lead != 9 || (distinct == 8 &&
                               cls_distinct[2] == 3 &&
                               cls_distinct[1] == 2 &&
                               cls_distinct[0] == 3 &&
                               cls_first[2] >= 0 &&
                               cls_first[2] < cls_first[0] &&
                               cls_first[0] < cls_first[1] &&
                               cls_last[2] < cls_last[1] &&
                               cls_last[1] < cls_last[0])) &&
                (lead != 10 || (distinct == 8 &&
                               cls_distinct[2] == 3 &&
                               cls_distinct[1] == 2 &&
                               cls_distinct[0] == 3 &&
                               cls_first[2] >= 0 &&
                               cls_first[2] < cls_first[0] &&
                               cls_first[0] < cls_first[1] &&
                               cls_last[2] < cls_last[1] &&
                               cls_last[1] < cls_last[0] &&
                               cls_runs <= 4)) &&
                (lead != 11 || (distinct == 8 &&
                               cls_distinct[2] == 3 &&
                               cls_distinct[1] == 2 &&
                               cls_distinct[0] == 3 &&
                               cls_first[2] >= 0 &&
                               cls_first[2] < cls_first[0] &&
                               cls_first[0] < cls_first[1] &&
                               cls_last[2] < cls_last[1] &&
                               cls_last[1] < cls_last[0] &&
                               cls_runs <= 4 &&
                               cls_run_len >= 2)) &&
                (lead != 12 || (distinct == 8 &&
                               cls_distinct[2] == 3 &&
                               cls_distinct[1] == 2 &&
                               cls_distinct[0] == 3 &&
                               cls_first[2] >= 0 &&
                               cls_first[2] < cls_first[0] &&
                               cls_first[0] < cls_first[1] &&
                               cls_last[2] < cls_last[1] &&
                               cls_last[1] < cls_last[0] &&
                               cls_runs <= 4 &&
                               cls_run_len >= 2 &&
                               cls_first_run_len == 3)))
                return 1; /* 半角段端点间距收紧成立 */
            state = 0; distinct = 0;
            cls_distinct[0] = cls_distinct[1] =
                cls_distinct[2] = 0;
            cls_first[0] = cls_first[1] = cls_first[2] = -1;
            cls_last[0] = cls_last[1] = cls_last[2] = -1;
            cls_runs = 0; cls_prev = -1; /* phase77 */
            cls_run_len = 0; /* phase78 */
            cls_first_run_len = 0; /* phase79 */
            pos_lo = pos_hi = -1; seg_pos = 0;
            seg_prev = seg_last = -1;
            memset(seenb, 0, sizeof(seenb));
            if (i + 2 < len && b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                state = 1; i += 3;
            } else if (i + 3 < len && b[i + 1] == '$' &&
                       b[i + 2] == '(' && b[i + 3] == 'D') {
                state = 4; i += 4;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'J') {
                state = 2; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'I') {
                state = 3; i += 3;
            } else if (i + 2 < len && b[i + 1] == '(' &&
                       b[i + 2] == 'B') {
                state = 0; i += 3;
            } else return 0;
        } else {
            if (state == 3) {
                uint8_t ch = b[i]; int cls;
                if (ch < 0x21 || ch > 0x5F) return 0;
                if (ch == 0x21 && pos_lo < 0) pos_lo = seg_pos;
                if (ch == 0x5F && pos_hi < 0) pos_hi = seg_pos;
                seg_prev = seg_last; seg_last = ch;
                if (ch >= '0' && ch <= '9') cls = 0;
                else if (ch >= 'A' && ch <= 'Z') cls = 1;
                else cls = 2; /* 标点类 */
                if (cls_first[cls] < 0) cls_first[cls] = seg_pos;
                cls_last[cls] = seg_pos; /* phase76 */
                if (cls != cls_prev) { /* phase77 类段数 */
                    if (cls_runs == 1)
                        cls_first_run_len = cls_run_len;
                    cls_runs++; cls_prev = cls;
                    cls_run_len = 1; /* phase78 */
                } else cls_run_len++; /* phase78 末段长 */
                seg_pos++;
                if (!seenb[ch]) {
                    seenb[ch] = 1; distinct++;
                    cls_distinct[cls]++;
                }
            }
            i += (state == 1 || state == 4) ? 2 : 1;
        }
    }
    return 0; /* 半角段未以转义收尾不计 */
}
static int uk_dv_exif_jis_halfwidth_endpoint_span_tight(
        const uint8_t *b, uint32_t len) {
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 5, 0); /* phase63 间距 <=5 */
}
/* DEVICE-HAL phase64: JIS 半角段端点间距再收紧 (先合
 * ext58 间距收紧, 再查成立段端点间距 <=4) */
static int uk_dv_exif_jis_halfwidth_endpoint_span_tighter(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_span_tight(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 4, 0);
}
/* DEVICE-HAL phase65: JIS 半角段端点间距再再收紧 (先合
 * ext59 间距再收紧, 再查成立段端点间距 <=3) */
static int uk_dv_exif_jis_halfwidth_endpoint_span_tightest(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_span_tighter(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 3, 0);
}
/* DEVICE-HAL phase66: JIS 半角段端点间距至多二 (先合
 * ext60 间距再再收紧, 再查成立段端点间距 <=2) */
static int uk_dv_exif_jis_halfwidth_endpoint_span_at_most_two(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_span_tightest(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 2, 0);
}
/* DEVICE-HAL phase67: JIS 半角段端点间距至多一 (先合
 * ext61 间距至多二, 再查成立段端点间距 <=1) */
static int uk_dv_exif_jis_halfwidth_endpoint_span_at_most_one(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_span_at_most_two(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 0);
}
/* DEVICE-HAL phase68: JIS 半角段端点首对 (先合 ext62
 * 间距至多一, 再查成立段端点对居段首 pos_lo==0) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_span_at_most_one(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 1);
}
/* DEVICE-HAL phase69: JIS 半角段端点首对加大写三
 * (先合 ext63 端点首对, 再查成立段大写类不同字节
 * >=3; 64B 评论上限内首尾双对需段长>=10、尾端点
 * 段长>=9 均超上限, 未取) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_upper_three(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 2);
}
/* DEVICE-HAL phase70: JIS 半角段端点首对加大写三数字三
 * (先合 ext64 端点首对加大写三, 再查成立段数字类不同
 * 字节 >=3; 大写三+数字三+标点三需段长>=9 超 64B
 * 评论上限, 未取) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_upper_digit_three(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_upper_three(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 3);
}
/* DEVICE-HAL phase71: JIS 半角段端点首对加标点三取舍
 * (先合 ext63 端点首对, 再查成立段标点类不同字节 >=3;
 * 大写三+数字三+标点三需段长>=9 超 64B 评论上限,
 * 与 ext65 大写三数字三取舍非超集: 标点二大写三数字三
 * 本面拒, 标点三大写二数字三/大写三数字二本面过) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 4);
}
/* DEVICE-HAL phase72: JIS 半角段端点首对标点三 标点恰三 distinct 恰八
 * (先合 ext66 端点首对加标点三取舍, 再查成立段不同字节
 * 恰八; 重复字节段长九 distinct 八过, distinct 九标点三
 * 段 ext66 过本面拒, 标点二 distinct 八本面拒) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 5);
}
/* DEVICE-HAL phase73: JIS 半角段端点首对类分布恰账
 * (先合 ext67 端点首对标点恰三 distinct 恰八, 再查成立段
 * 类分布恰标点三+大写三+数字二; 标点三+大写二+数字三
 * ext67 过本面拒) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 6);
}
/* DEVICE-HAL phase74: JIS halfwidth endpoint leading pair
 * class exact punct3+upper2+digit3 tradeoff (first ext67
 * punct exact three distinct exact eight; tradeoff vs
 * ext68 punct3+upper3+digit2, not superset) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 7);
}
/* DEVICE-HAL phase75: JIS halfwidth endpoint leading pair
 * class exact punct3+upper2+digit3 with class
 * first-appearance order punct then digit then upper
 * (first ext69 class exact tradeoff; punct-upper-digit
 * order passes ext69, rejected here) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 8);
}
/* DEVICE-HAL phase76: JIS halfwidth endpoint leading pair
 * class exact punct3+upper2+digit3 with class
 * first-appearance order punct-digit-upper and class
 * last-appearance order punct-upper-digit (first ext70
 * class order; upper-punct-digit last-order segment passes
 * ext70, rejected here) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 9);
}
/* DEVICE-HAL phase77: JIS halfwidth endpoint leading pair
 * class exact punct3+upper2+digit3 with class
 * first-appearance order punct-digit-upper, class
 * last-appearance order punct-upper-digit and class runs
 * at most four (first ext71 class-last-order; interleaved
 * six-run segment passes ext71, rejected here) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 10);
}
/* DEVICE-HAL phase78: JIS halfwidth endpoint leading pair
 * class exact punct3+upper2+digit3, first order
 * punct-digit-upper, last order punct-upper-digit, class
 * runs at most four and final class run at least two
 * (first ext72 class-runs; four-run singleton-final
 * segment passes ext72, rejected here) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 11);
}
/* DEVICE-HAL phase79: JIS first class run exactly three
 * (first ext73 final-run; repeated-punct first run of
 * four passes ext73, rejected here) */
static int uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three(
        const uint8_t *b, uint32_t len) {
    if (!uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two(b, len))
        return 0;
    return uk_dv_exif_jis_halfwidth_endpoint_span_tight_limit(
        b, len, 1, 12);
}
/* DEVICE-HAL phase63: 编码期步长恰一/界宽联动/间距收紧校验 */
static int uk_dv_exif_ext58_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_value_step_exact &&
        !uk_dv_exif_makernote_private_ok(d, 14))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_span_tight &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_span_tight(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase64: ext59 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext59_clear_state(uk_dv *d) {
    d->camera_exif_ext59_set = 0;
    d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_eighth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_tighter = 0;
    d->camera_exif_ext59_frames = 0;
    d->camera_exif_ext59_rejected = 0;
}
/* DEVICE-HAL phase64: 编码期步长恰一首值零/界宽联动收紧/间距再收紧校验 */
static int uk_dv_exif_ext59_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero &&
        !uk_dv_exif_makernote_private_ok(d, 15))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_eighth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_eighth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_span_tighter &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_span_tighter(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase65: ext60 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext60_clear_state(uk_dv *d) {
    d->camera_exif_ext60_set = 0;
    d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_two_three = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixteenth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_tightest = 0;
    d->camera_exif_ext60_frames = 0;
    d->camera_exif_ext60_rejected = 0;
}
/* DEVICE-HAL phase65: 编码期步长恰一首值零末值二三/界宽联动再收紧/间距再再收紧校验 */
static int uk_dv_exif_ext60_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_two_three &&
        !uk_dv_exif_makernote_private_ok(d, 16))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixteenth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_sixteenth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_span_tightest &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_span_tightest(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase66: ext61 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext61_clear_state(uk_dv *d) {
    d->camera_exif_ext61_set = 0;
    d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_three = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_second = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_at_most_two = 0;
    d->camera_exif_ext61_frames = 0;
    d->camera_exif_ext61_rejected = 0;
}
/* DEVICE-HAL phase66: 编码期步长恰一首值零末值恰三/界宽联动再再收紧/间距至多二校验 */
static int uk_dv_exif_ext61_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_three &&
        !uk_dv_exif_makernote_private_ok(d, 17))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_second &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_thirty_second_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_span_at_most_two &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_span_at_most_two(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase67: ext62 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext62_clear_state(uk_dv *d) {
    d->camera_exif_ext62_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_coexist_named = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_fourth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_at_most_one = 0;
    d->camera_exif_ext62_frames = 0;
    d->camera_exif_ext62_rejected = 0;
}
/* DEVICE-HAL phase67: 编码期 Canon三复合/界宽联动再再再收紧/间距至多一校验 */
static int uk_dv_exif_ext62_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_coexist_named &&
        !uk_dv_exif_makernote_private_ok(d, 18))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_fourth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_sixty_fourth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_span_at_most_one &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_span_at_most_one(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase68: ext63 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext63_clear_state(uk_dv *d) {
    d->camera_exif_ext63_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_one_twenty_eighth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair = 0;
    d->camera_exif_ext63_frames = 0;
    d->camera_exif_ext63_rejected = 0;
}
/* DEVICE-HAL phase68: 编码期 Canon三复合字数恰七/界宽联动再再再再收紧/端点首对校验 */
static int uk_dv_exif_ext63_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven &&
        !uk_dv_exif_makernote_private_ok(d, 19))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_one_twenty_eighth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_one_twenty_eighth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase69: ext64 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext64_clear_state(uk_dv *d) {
    d->camera_exif_ext64_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_three = 0;
    d->camera_exif_ext64_frames = 0;
    d->camera_exif_ext64_rejected = 0;
}
/* DEVICE-HAL phase69: 编码期 Canon三复合恰七字两两互异/界宽联动再再再再再收紧/端点首对大写三校验 */
static int uk_dv_exif_ext64_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct &&
        !uk_dv_exif_makernote_private_ok(d, 20))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_three &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_upper_three(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase70: ext65 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext65_clear_state(uk_dv *d) {
    d->camera_exif_ext65_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three = 0;
    d->camera_exif_ext65_frames = 0;
    d->camera_exif_ext65_rejected = 0;
}
/* DEVICE-HAL phase70: 编码期 Canon三复合恰七字两两Hamming至少三/界宽联动再再再再再再收紧/端点首对大写三数字三校验 */
static int uk_dv_exif_ext65_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three &&
        !uk_dv_exif_makernote_private_ok(d, 21))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_five_hundred_twelfth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_upper_digit_three(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase71: ext66 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext66_clear_state(uk_dv *d) {
    d->camera_exif_ext66_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff = 0;
    d->camera_exif_ext66_frames = 0;
    d->camera_exif_ext66_rejected = 0;
}
/* DEVICE-HAL phase71: 编码期 Canon三复合恰七字两两Hamming至少四/界宽联动再再再再再再再收紧/端点首对标点三取舍校验 */
static int uk_dv_exif_ext66_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four &&
        !uk_dv_exif_makernote_private_ok(d, 22))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase72: ext67 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext67_clear_state(uk_dv *d) {
    d->camera_exif_ext67_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight = 0;
    d->camera_exif_ext67_frames = 0;
    d->camera_exif_ext67_rejected = 0;
}
/* DEVICE-HAL phase72: 编码期 Canon三复合恰七字两两Hamming至少五/界宽联动再再再再再再再收紧/端点首对标点三标点恰三distinct恰八校验 */
static int uk_dv_exif_ext67_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five &&
        !uk_dv_exif_makernote_private_ok(d, 23))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase73: ext68 状态真删单源 (clear/会话复位同走) */
static void uk_dv_exif_ext68_clear_state(uk_dv *d) {
    d->camera_exif_ext68_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two = 0;
    d->camera_exif_ext68_frames = 0;
    d->camera_exif_ext68_rejected = 0;
}
/* DEVICE-HAL phase73: 编码期 Canon三复合恰七字两两Hamming至少六/界宽联动再再再再再再再再收紧/端点首对类分布恰账校验 */
static int uk_dv_exif_ext68_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six &&
        !uk_dv_exif_makernote_private_ok(d, 24))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase74: ext69 state true-delete single source */
static void uk_dv_exif_ext69_clear_state(uk_dv *d) {
    d->camera_exif_ext69_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff = 0;
    d->camera_exif_ext69_frames = 0;
    d->camera_exif_ext69_rejected = 0;
}
static int uk_dv_exif_ext69_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct &&
        !uk_dv_exif_makernote_private_ok(d, 25))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase75: ext70 state true-delete single source */
static void uk_dv_exif_ext70_clear_state(uk_dv *d) {
    d->camera_exif_ext70_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper = 0;
    d->camera_exif_ext70_frames = 0;
    d->camera_exif_ext70_rejected = 0;
}
static int uk_dv_exif_ext70_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct &&
        !uk_dv_exif_makernote_private_ok(d, 26))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase76: ext71 state true-delete single source */
static void uk_dv_exif_ext71_clear_state(uk_dv *d) {
    d->camera_exif_ext71_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit = 0;
    d->camera_exif_ext71_frames = 0;
    d->camera_exif_ext71_rejected = 0;
}
static int uk_dv_exif_ext71_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct &&
        !uk_dv_exif_makernote_private_ok(d, 27))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase77: ext72 state true-delete single source */
static void uk_dv_exif_ext72_clear_state(uk_dv *d) {
    d->camera_exif_ext72_set = 0;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct = 0;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth = 0;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four = 0;
    d->camera_exif_ext72_frames = 0;
    d->camera_exif_ext72_rejected = 0;
}
static int uk_dv_exif_ext72_consistent(uk_dv *d) {
    if (d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct &&
        !uk_dv_exif_makernote_private_ok(d, 28))
        return 0;
    if (d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth_ok(d))
        return 0;
    if (d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase78: ext73 state true-delete single source */
static void uk_dv_exif_ext73_clear_state(uk_dv *d) {
    d->camera_exif_ext73_set = 0;
    d->camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct = 0;
    d->camera_strict_icc_four_channel_curve_width_linkage_zero = 0;
    d->camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two = 0;
    d->camera_exif_ext73_frames = 0;
    d->camera_exif_ext73_rejected = 0;
}
static int uk_dv_exif_ext73_consistent(uk_dv *d) {
    if (d->camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct &&
        !uk_dv_exif_makernote_private_ok(d, 29))
        return 0;
    if (d->camera_strict_icc_four_channel_curve_width_linkage_zero &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_zero_ok(d))
        return 0;
    if (d->camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase79: ext74 state true-delete single source */
static void uk_dv_exif_ext74_clear_state(uk_dv *d) {
    d->camera_exif_ext74_set = 0;
    d->camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct = 0;
    d->camera_strict_icc_four_channel_curve_width_linkage_zero_curv_only = 0;
    d->camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three = 0;
    d->camera_exif_ext74_frames = 0;
    d->camera_exif_ext74_rejected = 0;
}
static int uk_dv_exif_ext74_consistent(uk_dv *d) {
    if (d->camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct &&
        !uk_dv_exif_makernote_private_ok(d, 30))
        return 0;
    if (d->camera_strict_icc_four_channel_curve_width_linkage_zero_curv_only &&
        !uk_dv_exif_icc_four_channel_curve_width_linkage_zero_curv_only_ok(d))
        return 0;
    if (d->camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three &&
        (!d->camera_exif_ext11_set ||
         d->camera_exif_user_comment_charset !=
             UK_DV_EXIF_UC_JIS ||
         !uk_dv_exif_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three(
             d->camera_exif_user_comment_bytes,
             d->camera_exif_user_comment_len)))
        return 0;
    return 1;
}
/* DEVICE-HAL phase43: 熵扫描数据跨度 (偏移+长, SOS 段后至
 * EOI 前); 返回长, -1 形坏。scan_len 同源包装。 */
static int uk_dv_jpeg_scan_span(const uint8_t *b, int n,
                                int *off_out) {
    int at = 2;
    if (n < 4 || b[0] != 0xFF || b[1] != 0xD8 ||
        b[n - 2] != 0xFF || b[n - 1] != 0xD9) return -1;
    while (at + 4 <= n - 2) {
        int seglen;
        if (b[at] != 0xFF) return -1;
        seglen = ((int)b[at + 2] << 8) | b[at + 3];
        if (seglen < 2 || at + 2 + seglen > n - 2) return -1;
        if (b[at + 1] == 0xDA) { /* SOS */
            *off_out = at + 2 + seglen;
            return n - 2 - *off_out;
        }
        at += 2 + seglen;
    }
    return -1;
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
    uk_dv_exif_ext20_clear_state(d); /* DEVICE-HAL phase25 连带真删 */
    uk_dv_exif_ext21_clear_state(d); /* DEVICE-HAL phase26 连带真删 */
    uk_dv_exif_ext22_clear_state(d); /* DEVICE-HAL phase27 连带真删 */
    uk_dv_exif_ext23_clear_state(d); /* DEVICE-HAL phase28 连带真删 */
    uk_dv_exif_ext24_clear_state(d); /* DEVICE-HAL phase29 连带真删 */
    uk_dv_exif_ext25_clear_state(d); /* DEVICE-HAL phase30 连带真删 */
    uk_dv_exif_ext26_clear_state(d); /* DEVICE-HAL phase31 连带真删 */
    uk_dv_exif_ext27_clear_state(d); /* DEVICE-HAL phase32 连带真删 */
    uk_dv_exif_ext28_clear_state(d); /* DEVICE-HAL phase33 连带真删 */
    uk_dv_exif_ext29_clear_state(d); /* DEVICE-HAL phase34 连带真删 */
    uk_dv_exif_ext30_clear_state(d); /* DEVICE-HAL phase35 连带真删 */
    uk_dv_exif_ext31_clear_state(d); /* DEVICE-HAL phase36 连带真删 */
    uk_dv_exif_ext32_clear_state(d); /* DEVICE-HAL phase37 连带真删 */
    uk_dv_exif_ext33_clear_state(d); /* DEVICE-HAL phase38 连带真删 */
    uk_dv_exif_ext34_clear_state(d); /* DEVICE-HAL phase39 连带真删 */
    uk_dv_exif_ext35_clear_state(d); /* DEVICE-HAL phase40 连带真删 */
    uk_dv_exif_ext36_clear_state(d); /* DEVICE-HAL phase41 连带真删 */
    uk_dv_exif_ext37_clear_state(d); /* DEVICE-HAL phase42 连带真删 */
    uk_dv_exif_ext38_clear_state(d); /* DEVICE-HAL phase43 连带真删 */
    uk_dv_exif_ext39_clear_state(d); /* DEVICE-HAL phase44 连带真删 */
    uk_dv_exif_ext40_clear_state(d); /* DEVICE-HAL phase45 连带真删 */
    uk_dv_exif_ext41_clear_state(d); /* DEVICE-HAL phase46 连带真删 */
    uk_dv_exif_ext42_clear_state(d); /* DEVICE-HAL phase47 连带真删 */
    uk_dv_exif_ext43_clear_state(d); /* DEVICE-HAL phase48 连带真删 */
    uk_dv_exif_ext44_clear_state(d); /* DEVICE-HAL phase49 连带真删 */
    uk_dv_exif_ext45_clear_state(d); /* DEVICE-HAL phase50 连带真删 */
    uk_dv_exif_ext46_clear_state(d); /* DEVICE-HAL phase51 连带真删 */
    uk_dv_exif_ext47_clear_state(d); /* DEVICE-HAL phase52 连带真删 */
    uk_dv_exif_ext48_clear_state(d); /* DEVICE-HAL phase53 连带真删 */
    uk_dv_exif_ext49_clear_state(d); /* DEVICE-HAL phase54 连带真删 */
    uk_dv_exif_ext50_clear_state(d); /* DEVICE-HAL phase55 连带真删 */
    uk_dv_exif_ext51_clear_state(d); /* DEVICE-HAL phase56 连带真删 */
    uk_dv_exif_ext52_clear_state(d); /* DEVICE-HAL phase57 连带真删 */
    uk_dv_exif_ext53_clear_state(d); /* DEVICE-HAL phase58 连带真删 */
    uk_dv_exif_ext54_clear_state(d); /* DEVICE-HAL phase59 连带真删 */
    uk_dv_exif_ext55_clear_state(d); /* DEVICE-HAL phase60 连带真删 */
    uk_dv_exif_ext56_clear_state(d); /* DEVICE-HAL phase61 连带真删 */
    uk_dv_exif_ext57_clear_state(d); /* DEVICE-HAL phase62 连带真删 */
    uk_dv_exif_ext58_clear_state(d); /* DEVICE-HAL phase63 连带真删 */
    uk_dv_exif_ext59_clear_state(d); /* DEVICE-HAL phase64 连带真删 */
    uk_dv_exif_ext60_clear_state(d); /* DEVICE-HAL phase65 连带真删 */
    uk_dv_exif_ext61_clear_state(d); /* DEVICE-HAL phase66 连带真删 */
    uk_dv_exif_ext62_clear_state(d); /* DEVICE-HAL phase67 连带真删 */
    uk_dv_exif_ext63_clear_state(d); /* DEVICE-HAL phase68 连带真删 */
    uk_dv_exif_ext64_clear_state(d); /* DEVICE-HAL phase69 连带真删 */
    uk_dv_exif_ext65_clear_state(d); /* DEVICE-HAL phase70 连带真删 */
    uk_dv_exif_ext66_clear_state(d); /* DEVICE-HAL phase71 连带真删 */
    uk_dv_exif_ext67_clear_state(d); /* DEVICE-HAL phase72 连带真删 */
    uk_dv_exif_ext68_clear_state(d); /* DEVICE-HAL phase73 连带真删 */
    uk_dv_exif_ext69_clear_state(d); /* DEVICE-HAL phase74 连带真删 */
    uk_dv_exif_ext70_clear_state(d); /* DEVICE-HAL phase75 连带真删 */
    uk_dv_exif_ext71_clear_state(d); /* DEVICE-HAL phase76 连带真删 */
    uk_dv_exif_ext72_clear_state(d); /* DEVICE-HAL phase77 连带真删 */
    uk_dv_exif_ext73_clear_state(d); /* DEVICE-HAL phase78 连带真删 */
    uk_dv_exif_ext74_clear_state(d); /* DEVICE-HAL phase79 连带真删 */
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
/* DEVICE-HAL phase40: LONG[count] 标签 (count1 内联否则数组 blob) */
static void uk_dv_exif_longs(uint8_t *t, size_t *cursor, size_t at,
                             uint32_t tag, const uint32_t *vals,
                             uint32_t count) {
    if (count == 1)
        uk_dv_exif_entry(t + at, tag, 4, 1, vals[0]);
    else {
        uint8_t bb[16]; uint32_t i;
        for (i = 0; i < count; i++)
            uk_dv_exif_put32(bb + i * 4, vals[i]);
        uk_dv_exif_entry(t + at, tag, 4, count,
            (uint32_t)uk_dv_exif_blob(t, cursor, bb,
                                      (size_t)count * 4));
    }
}
/* DEVICE-HAL phase40: 数据块先入数据区, 偏移数组标签指真数据 */
static void uk_dv_exif_data_offsets(uint8_t *t, size_t *cursor,
                                    size_t at, uint32_t tag,
                                    const uint8_t data[4][64],
                                    const uint32_t *lens,
                                    uint32_t count) {
    uint32_t offs[4], i;
    for (i = 0; i < count; i++)
        offs[i] = (uint32_t)uk_dv_exif_blob(t, cursor, data[i],
                                            lens[i]);
    uk_dv_exif_longs(t, cursor, at, tag, offs, count);
}
/* DEVICE-HAL phase44: 大数据块 (步长 256) 偏移数组标签 */
static void uk_dv_exif_data_offsets_big(uint8_t *t, size_t *cursor,
                                    size_t at, uint32_t tag,
                                    const uint8_t data[4][256],
                                    const uint32_t *lens,
                                    uint32_t count) {
    uint32_t offs[4], i;
    for (i = 0; i < count; i++)
        offs[i] = (uint32_t)uk_dv_exif_blob(t, cursor, data[i],
                                            lens[i]);
    uk_dv_exif_longs(t, cursor, at, tag, offs, count);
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
    /* DEVICE-HAL phase25 传真/CFA/时区/噪声余标签面 */
    int ext20 = d->camera_exif_ext20_set;
    int has_badfax = ext20 && d->camera_exif_bad_fax_lines >= 0;
    int has_cleanfax = ext20 && d->camera_exif_clean_fax_data >= 0;
    int has_consfax = ext20 &&
        d->camera_exif_consecutive_bad_fax_lines >= 0;
    int has_cfaplane = ext20 && d->camera_exif_cfa_plane_count;
    int has_interlace = ext20 && d->camera_exif_interlace >= 0;
    int has_tzoffset = ext20 && d->camera_exif_timezone_count;
    int has_selftimer = ext20 && d->camera_exif_self_timer_mode >= 0;
    int has_noise = ext20 && d->camera_exif_noise_len;
    /* DEVICE-HAL phase40 条带/瓷砖/JPEG表数据面 */
    int ext35 = d->camera_exif_ext35_set;
    /* DEVICE-HAL phase44: ext39 大数据同标签面 (与 ext35
     * 同在场编码已拒, 此处至多一面供数) */
    int ext39 = d->camera_exif_ext39_set;
    int has_strips = (ext35 && d->camera_exif_strip_count) ||
        (ext39 && d->camera_exif_big_strip_count);
    int has_tiles = (ext35 && d->camera_exif_tile_count) ||
        (ext39 && d->camera_exif_big_tile_count);
    int has_jpegtables = (ext35 && d->camera_exif_jpeg_tables_len) ||
        (ext39 && d->camera_exif_big_jpeg_tables_len);
    int has_jpegq = (ext35 && d->camera_exif_jpeg_q_len) ||
        (ext39 && d->camera_exif_big_jpeg_q_len);
    int has_jpegdc = (ext35 && d->camera_exif_jpeg_dc_len) ||
        (ext39 && d->camera_exif_big_jpeg_dc_len);
    int has_jpegac = (ext35 && d->camera_exif_jpeg_ac_len) ||
        (ext39 && d->camera_exif_big_jpeg_ac_len);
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
                         has_xclip + has_yclip + has_badfax +
                         has_cleanfax + has_consfax + has_cfaplane +
                         has_interlace + has_tzoffset +
                         has_selftimer + 2 * has_strips +
                         2 * has_tiles + has_jpegtables +
                         has_jpegq + has_jpegdc + has_jpegac);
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
                         has_stdid + has_noise);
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
            /* phase25: noise<=64 偶对齐余量 */
            65 +
            /* phase40: 条带/瓷砖各 4x64 数据 + 偏移/计数数组
             * 各 16, jpegtables<=256, q/dc/ac 各<=128, 偶对齐 */
            4 * 65 + 17 + 17 + 4 * 65 + 17 + 17 + 257 +
            129 + 129 + 129 +
            /* phase44: 大条带/瓷砖各 4x256 + 流<=1024 +
             * q/dc/ac 各<=256, 偶对齐余量 (与 phase40 面
             * 互斥供数, 上界同留不冒充) */
            4 * 257 + 4 * 257 + 1025 + 257 + 257 + 257 +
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
    if (has_strips && ext39) /* DEVICE-HAL phase44 大条带偏移 */
        uk_dv_exif_data_offsets_big(t, &cursor,
            ifd0_off + 2 + i0++ * 12, 0x0111,
            d->camera_exif_big_strip_data,
            d->camera_exif_big_strip_len,
            d->camera_exif_big_strip_count);
    else if (has_strips) /* DEVICE-HAL phase40 StripOffsets */
        uk_dv_exif_data_offsets(t, &cursor,
            ifd0_off + 2 + i0++ * 12, 0x0111,
            d->camera_exif_strip_data, d->camera_exif_strip_len,
            d->camera_exif_strip_count);
    uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0112, 3, 1,
                     d->camera_exif_set ?
                     d->camera_exif_orientation : 1);
    if (has_samples) /* DEVICE-HAL phase15 SamplesPerPixel SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0115, 3,
            1, (uint32_t)d->camera_exif_samples_per_pixel);
    if (has_rows) /* DEVICE-HAL phase21 RowsPerStrip LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0116, 4,
            1, d->camera_exif_rows_per_strip);
    if (has_strips) /* StripByteCounts (phase40/44 同标签) */
        uk_dv_exif_longs(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0117, ext39 ? d->camera_exif_big_strip_len
                          : d->camera_exif_strip_len,
            ext39 ? d->camera_exif_big_strip_count
                  : d->camera_exif_strip_count);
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
    if (has_tiles && ext39) { /* DEVICE-HAL phase44 大瓷砖 */
        uk_dv_exif_data_offsets_big(t, &cursor,
            ifd0_off + 2 + i0++ * 12, 0x0144,
            d->camera_exif_big_tile_data,
            d->camera_exif_big_tile_len,
            d->camera_exif_big_tile_count);
        uk_dv_exif_longs(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0145, d->camera_exif_big_tile_len,
            d->camera_exif_big_tile_count);
    } else if (has_tiles) { /* DEVICE-HAL phase40 TileOffsets */
        uk_dv_exif_data_offsets(t, &cursor,
            ifd0_off + 2 + i0++ * 12, 0x0144,
            d->camera_exif_tile_data, d->camera_exif_tile_len,
            d->camera_exif_tile_count);
        uk_dv_exif_longs(t, &cursor, ifd0_off + 2 + i0++ * 12,
            0x0145, d->camera_exif_tile_len,
            d->camera_exif_tile_count);
    }
    if (has_badfax) /* DEVICE-HAL phase25 BadFaxLines LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0146, 4,
            1, (uint32_t)d->camera_exif_bad_fax_lines);
    if (has_cleanfax) /* CleanFaxData SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0147, 3,
            1, (uint32_t)d->camera_exif_clean_fax_data);
    if (has_consfax) /* ConsecutiveBadFaxLines LONG */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0148, 4,
            1, (uint32_t)d->camera_exif_consecutive_bad_fax_lines);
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
    if (has_jpegtables) /* DEVICE-HAL phase40 JPEGTables LONG 偏移 */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x015B, 4,
            1, (uint32_t)uk_dv_exif_blob(t, &cursor,
                ext39 ? d->camera_exif_big_jpeg_tables
                      : d->camera_exif_jpeg_tables,
                ext39 ? d->camera_exif_big_jpeg_tables_len
                      : d->camera_exif_jpeg_tables_len));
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
    if (has_jpegq) /* DEVICE-HAL phase40 JPEGQTables LONG 偏移 */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0207, 4,
            1, (uint32_t)uk_dv_exif_blob(t, &cursor,
                ext39 ? d->camera_exif_big_jpeg_q_tables
                      : d->camera_exif_jpeg_q_tables,
                ext39 ? d->camera_exif_big_jpeg_q_len
                      : d->camera_exif_jpeg_q_len));
    if (has_jpegdc) /* JPEGDCTables LONG 偏移 */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0208, 4,
            1, (uint32_t)uk_dv_exif_blob(t, &cursor,
                ext39 ? d->camera_exif_big_jpeg_dc_tables
                      : d->camera_exif_jpeg_dc_tables,
                ext39 ? d->camera_exif_big_jpeg_dc_len
                      : d->camera_exif_jpeg_dc_len));
    if (has_jpegac) /* JPEGACTables LONG 偏移 */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x0209, 4,
            1, (uint32_t)uk_dv_exif_blob(t, &cursor,
                ext39 ? d->camera_exif_big_jpeg_ac_tables
                      : d->camera_exif_jpeg_ac_tables,
                ext39 ? d->camera_exif_big_jpeg_ac_len
                      : d->camera_exif_jpeg_ac_len));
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
    if (has_cfaplane) { /* DEVICE-HAL phase25 CFAPlaneColor BYTE[n] */
        uint32_t cv = 0, ci;
        for (ci = 0; ci < d->camera_exif_cfa_plane_count; ci++)
            cv |= (uint32_t)d->camera_exif_cfa_plane_color[ci]
                  << (8 * ci);
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x828E, 1,
            d->camera_exif_cfa_plane_count, cv);
    }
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
    if (has_interlace) /* DEVICE-HAL phase25 Interlace SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x8829, 3,
            1, (uint32_t)d->camera_exif_interlace);
    if (has_tzoffset) { /* TimeZoneOffset SSHORT[n] 内联 */
        uint32_t tv = (uint16_t)d->camera_exif_timezone_offset[0];
        if (d->camera_exif_timezone_count == 2)
            tv |= (uint32_t)(uint16_t)
                  d->camera_exif_timezone_offset[1] << 16;
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x882A, 8,
            d->camera_exif_timezone_count, tv);
    }
    if (has_selftimer) /* SelfTimerMode SHORT */
        uk_dv_exif_entry(t + ifd0_off + 2 + i0++ * 12, 0x882B, 3,
            1, (uint32_t)d->camera_exif_self_timer_mode);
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
    if (has_noise) { /* DEVICE-HAL phase25 Noise UNDEFINED[len] */
        uint32_t nl = d->camera_exif_noise_len;
        if (nl <= 4) {
            uint8_t nb[4] = {0, 0, 0, 0};
            memcpy(nb, d->camera_exif_noise, nl);
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x920D,
                             7, nl, uk_dv_exif_pack4(nb));
        } else
            uk_dv_exif_entry(t + exif_off + 2 + ie++ * 12, 0x920D,
                7, nl, (uint32_t)uk_dv_exif_blob(
                    t, &cursor, d->camera_exif_noise, nl));
    }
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
    if (in->maker_note_len > 96) return -UK_DV_ERANGE;
    for (i = in->maker_note_len; i < 96; i++)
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
    memcpy(d->camera_exif_maker_note, in->maker_note, 96);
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
    memcpy(out->maker_note, d->camera_exif_maker_note, 96);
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
/* DEVICE-HAL phase16/45/46/47: JIS 面 ISO-2022-JP 校验
 * (ASCII 态可打印/tab; ESC$B/ESC$@ 入汉字态、ESC$(D 入
 * JIS X 0212 态, 双字节 0x21..0x7E 成对; ESC(I 入 JIS
 * X 0201 半角片假名态, 单字节 0x21..0x5F; ESC(J 入 JIS
 * X 0201 罗马字态, 可打印单字节, 罗马字态收尾合法;
 * ESC(B 回 ASCII 态; 汉字/半角态未回 ASCII/罗马字拒;
 * SO/SI 不收) */
static int uk_dv_exif_uc_jis_ok(const uint8_t *b, uint32_t len) {
    uint32_t i = 0; int kanji = 0;
    /* 1 双字节态 2 半角片假名态 3 罗马字态 */
    if (!len) return -UK_DV_EINVAL;
    while (i < len) {
        if (b[i] == 0x1B) {
            if (i + 2 >= len) return -UK_DV_EINVAL;
            if (b[i + 1] == '$' &&
                (b[i + 2] == 'B' || b[i + 2] == '@')) {
                kanji = 1; i += 3;
            } else if (b[i + 1] == '$' && b[i + 2] == '(' &&
                       i + 3 < len && b[i + 3] == 'D') {
                kanji = 1; i += 4; /* DEVICE-HAL phase45 X 0212 */
            } else if (b[i + 1] == '(' && b[i + 2] == 'I') {
                kanji = 2; i += 3; /* DEVICE-HAL phase46 半角片假名 */
            } else if (b[i + 1] == '(' && b[i + 2] == 'J') {
                kanji = 3; i += 3; /* DEVICE-HAL phase47 罗马字 */
            } else if (b[i + 1] == '(' && b[i + 2] == 'B') {
                kanji = 0; i += 3;
            } else return -UK_DV_EINVAL;
        } else if (kanji == 3) {
            if (b[i] != 0x09 && (b[i] < 0x20 || b[i] > 0x7E))
                return -UK_DV_EINVAL;
            i++;
        } else if (kanji == 2) {
            if (b[i] < 0x21 || b[i] > 0x5F)
                return -UK_DV_EINVAL;
            i++;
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
    return (kanji == 1 || kanji == 2) ? -UK_DV_EINVAL : 0;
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
         in->intercolor_profile_len > 512)) /* DEVICE-HAL phase37 */
        return -UK_DV_EINVAL;
    for (i = (int)in->intercolor_profile_len; i < 512; i++)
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
           in->intercolor_profile,
           sizeof(d->camera_exif_intercolor_profile));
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
           d->camera_exif_intercolor_profile,
           sizeof(out->intercolor_profile));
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
    if (in->transfer_count && in->transfer_count != 256 &&
        in->transfer_count != 768)
        return -UK_DV_EINVAL; /* phase38 单通道 256 或三通道 */
    if (in->transfer_count)
        for (ch = 0; ch < (int)(in->transfer_count / 256); ch++)
            for (i = 1; i < 256; i++)
                if (in->transfer_function[ch * 256 + i] <
                    in->transfer_function[ch * 256 + i - 1])
                    return -UK_DV_EINVAL; /* 每通道单调不减 */
    for (i = (int)in->transfer_count; i < 768; i++)
        if (in->transfer_function[i])
            return -UK_DV_EINVAL; /* count 后隐藏项拒 */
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
/* DEVICE-HAL phase25: ext20 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext20(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext20 *in) {
    int e; uint32_t i, j;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (in->bad_fax_lines < -1 || in->clean_fax_data < -1 ||
        in->clean_fax_data > 2 ||
        in->consecutive_bad_fax_lines < -1)
        return -UK_DV_EINVAL; /* 传真三标签范围 */
    if (in->bad_fax_lines >= 0 &&
        in->consecutive_bad_fax_lines > in->bad_fax_lines)
        return -UK_DV_EINVAL; /* 连续坏行不超总坏行 */
    if ((in->bad_fax_lines == 0 && in->clean_fax_data > 0) ||
        (in->clean_fax_data == 0 && in->bad_fax_lines > 0))
        return -UK_DV_EINVAL; /* 无错与坏行计数联动 */
    if (in->cfa_plane_count > 4) return -UK_DV_EINVAL;
    for (i = 0; i < in->cfa_plane_count; i++) {
        if (in->cfa_plane_color[i] > 6) return -UK_DV_EINVAL;
        for (j = 0; j < i; j++)
            if (in->cfa_plane_color[j] == in->cfa_plane_color[i])
                return -UK_DV_EINVAL; /* 平面色不重复 */
    }
    for (i = in->cfa_plane_count; i < 4; i++)
        if (in->cfa_plane_color[i]) return -UK_DV_EINVAL;
    if (in->interlace < -1 || in->interlace > 1)
        return -UK_DV_EINVAL;
    if (in->timezone_count > 2) return -UK_DV_EINVAL;
    for (i = 0; i < in->timezone_count; i++)
        if (in->timezone_offset[i] < -12 ||
            in->timezone_offset[i] > 14)
            return -UK_DV_EINVAL; /* GMT 时差范围 */
    for (i = in->timezone_count; i < 2; i++)
        if (in->timezone_offset[i]) return -UK_DV_EINVAL;
    if (in->self_timer_mode < -1 || in->self_timer_mode > 1)
        return -UK_DV_EINVAL;
    if (in->noise_len > 64) return -UK_DV_EINVAL;
    for (i = in->noise_len; i < 64; i++)
        if (in->noise[i]) return -UK_DV_EINVAL; /* 隐藏字节拒 */
    if (in->bad_fax_lines < 0 && in->clean_fax_data < 0 &&
        in->consecutive_bad_fax_lines < 0 &&
        !in->cfa_plane_count && in->interlace < 0 &&
        !in->timezone_count && in->self_timer_mode < 0 &&
        !in->noise_len)
        return -UK_DV_EINVAL; /* 至少一项在场 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext20_set = 1;
    d->camera_exif_bad_fax_lines = in->bad_fax_lines;
    d->camera_exif_clean_fax_data = in->clean_fax_data;
    d->camera_exif_consecutive_bad_fax_lines =
        in->consecutive_bad_fax_lines;
    memcpy(d->camera_exif_cfa_plane_color, in->cfa_plane_color, 4);
    d->camera_exif_cfa_plane_count = in->cfa_plane_count;
    d->camera_exif_interlace = in->interlace;
    memcpy(d->camera_exif_timezone_offset, in->timezone_offset,
           sizeof(d->camera_exif_timezone_offset));
    d->camera_exif_timezone_count = in->timezone_count;
    d->camera_exif_self_timer_mode = in->self_timer_mode;
    memcpy(d->camera_exif_noise, in->noise, 64);
    d->camera_exif_noise_len = in->noise_len;
    d->camera_exif_ext20_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext20(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext20 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    out->bad_fax_lines = -1; out->clean_fax_data = -1;
    out->consecutive_bad_fax_lines = -1;
    out->interlace = -1; out->self_timer_mode = -1;
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext20_set) return 0;
    out->set = 1;
    out->bad_fax_lines = d->camera_exif_bad_fax_lines;
    out->clean_fax_data = d->camera_exif_clean_fax_data;
    out->consecutive_bad_fax_lines =
        d->camera_exif_consecutive_bad_fax_lines;
    memcpy(out->cfa_plane_color, d->camera_exif_cfa_plane_color, 4);
    out->cfa_plane_count = d->camera_exif_cfa_plane_count;
    out->interlace = d->camera_exif_interlace;
    memcpy(out->timezone_offset, d->camera_exif_timezone_offset,
           sizeof(out->timezone_offset));
    out->timezone_count = d->camera_exif_timezone_count;
    out->self_timer_mode = d->camera_exif_self_timer_mode;
    memcpy(out->noise, d->camera_exif_noise, 64);
    out->noise_len = d->camera_exif_noise_len;
    out->exif_frames = d->camera_exif_ext20_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext20(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext20_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase26: ext21 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext21(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext21 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_sample_counts != 0 &&
         in->strict_sample_counts != 1) ||
        (in->strict_cfa_counts != 0 &&
         in->strict_cfa_counts != 1) ||
        (in->strict_frame_form != 0 &&
         in->strict_frame_form != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_sample_counts && !in->strict_cfa_counts &&
        !in->strict_frame_form)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext21_set = 1;
    d->camera_exif_strict_sample_counts =
        in->strict_sample_counts;
    d->camera_exif_strict_cfa_counts = in->strict_cfa_counts;
    d->camera_exif_strict_frame_form = in->strict_frame_form;
    d->camera_exif_ext21_frames = 0;
    d->camera_exif_ext21_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext21(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext21 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext21_set) return 0;
    out->set = 1;
    out->strict_sample_counts =
        d->camera_exif_strict_sample_counts;
    out->strict_cfa_counts = d->camera_exif_strict_cfa_counts;
    out->strict_frame_form = d->camera_exif_strict_frame_form;
    out->exif_frames = d->camera_exif_ext21_frames;
    out->rejected_encodes = d->camera_exif_ext21_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext21(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext21_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase27: ext22 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext22(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext22 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_photometric_samples != 0 &&
         in->strict_photometric_samples != 1) ||
        (in->strict_bits_broadcast != 0 &&
         in->strict_bits_broadcast != 1) ||
        (in->strict_color_space_tags != 0 &&
         in->strict_color_space_tags != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_photometric_samples &&
        !in->strict_bits_broadcast &&
        !in->strict_color_space_tags)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext22_set = 1;
    d->camera_exif_strict_photometric_samples =
        in->strict_photometric_samples;
    d->camera_exif_strict_bits_broadcast =
        in->strict_bits_broadcast;
    d->camera_exif_strict_color_space_tags =
        in->strict_color_space_tags;
    d->camera_exif_ext22_frames = 0;
    d->camera_exif_ext22_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext22(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext22 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext22_set) return 0;
    out->set = 1;
    out->strict_photometric_samples =
        d->camera_exif_strict_photometric_samples;
    out->strict_bits_broadcast =
        d->camera_exif_strict_bits_broadcast;
    out->strict_color_space_tags =
        d->camera_exif_strict_color_space_tags;
    out->exif_frames = d->camera_exif_ext22_frames;
    out->rejected_encodes = d->camera_exif_ext22_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext22(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext22_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase28: ext23 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext23(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext23 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_palette_colormap != 0 &&
         in->strict_palette_colormap != 1) ||
        (in->strict_planar_layout != 0 &&
         in->strict_planar_layout != 1) ||
        (in->strict_bits_value_domain != 0 &&
         in->strict_bits_value_domain != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_palette_colormap &&
        !in->strict_planar_layout &&
        !in->strict_bits_value_domain)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext23_set = 1;
    d->camera_exif_strict_palette_colormap =
        in->strict_palette_colormap;
    d->camera_exif_strict_planar_layout =
        in->strict_planar_layout;
    d->camera_exif_strict_bits_value_domain =
        in->strict_bits_value_domain;
    d->camera_exif_ext23_frames = 0;
    d->camera_exif_ext23_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext23(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext23 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext23_set) return 0;
    out->set = 1;
    out->strict_palette_colormap =
        d->camera_exif_strict_palette_colormap;
    out->strict_planar_layout = d->camera_exif_strict_planar_layout;
    out->strict_bits_value_domain =
        d->camera_exif_strict_bits_value_domain;
    out->exif_frames = d->camera_exif_ext23_frames;
    out->rejected_encodes = d->camera_exif_ext23_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext23(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext23_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase29: ext24 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext24(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext24 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_complex_domain != 0 &&
         in->strict_complex_domain != 1) ||
        (in->strict_undefined_format != 0 &&
         in->strict_undefined_format != 1) ||
        (in->strict_domain_consistency != 0 &&
         in->strict_domain_consistency != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_complex_domain &&
        !in->strict_undefined_format &&
        !in->strict_domain_consistency)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext24_set = 1;
    d->camera_exif_strict_complex_domain =
        in->strict_complex_domain;
    d->camera_exif_strict_undefined_format =
        in->strict_undefined_format;
    d->camera_exif_strict_domain_consistency =
        in->strict_domain_consistency;
    d->camera_exif_ext24_frames = 0;
    d->camera_exif_ext24_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext24(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext24 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext24_set) return 0;
    out->set = 1;
    out->strict_complex_domain =
        d->camera_exif_strict_complex_domain;
    out->strict_undefined_format =
        d->camera_exif_strict_undefined_format;
    out->strict_domain_consistency =
        d->camera_exif_strict_domain_consistency;
    out->exif_frames = d->camera_exif_ext24_frames;
    out->rejected_encodes = d->camera_exif_ext24_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext24(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext24_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase30: ext25 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext25(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext25 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_gray_response != 0 &&
         in->strict_gray_response != 1) ||
        (in->strict_transfer_function != 0 &&
         in->strict_transfer_function != 1) ||
        (in->strict_undefined_curves != 0 &&
         in->strict_undefined_curves != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_gray_response &&
        !in->strict_transfer_function &&
        !in->strict_undefined_curves)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext25_set = 1;
    d->camera_exif_strict_gray_response =
        in->strict_gray_response;
    d->camera_exif_strict_transfer_function =
        in->strict_transfer_function;
    d->camera_exif_strict_undefined_curves =
        in->strict_undefined_curves;
    d->camera_exif_ext25_frames = 0;
    d->camera_exif_ext25_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext25(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext25 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext25_set) return 0;
    out->set = 1;
    out->strict_gray_response =
        d->camera_exif_strict_gray_response;
    out->strict_transfer_function =
        d->camera_exif_strict_transfer_function;
    out->strict_undefined_curves =
        d->camera_exif_strict_undefined_curves;
    out->exif_frames = d->camera_exif_ext25_frames;
    out->rejected_encodes = d->camera_exif_ext25_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext25(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext25_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase31: ext26 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext26(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext26 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_transfer_range_values != 0 &&
         in->strict_transfer_range_values != 1) ||
        (in->strict_gray_curve_endpoints != 0 &&
         in->strict_gray_curve_endpoints != 1) ||
        (in->strict_transfer_endpoints != 0 &&
         in->strict_transfer_endpoints != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_transfer_range_values &&
        !in->strict_gray_curve_endpoints &&
        !in->strict_transfer_endpoints)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext26_set = 1;
    d->camera_exif_strict_transfer_range_values =
        in->strict_transfer_range_values;
    d->camera_exif_strict_gray_curve_endpoints =
        in->strict_gray_curve_endpoints;
    d->camera_exif_strict_transfer_endpoints =
        in->strict_transfer_endpoints;
    d->camera_exif_ext26_frames = 0;
    d->camera_exif_ext26_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext26(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext26 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext26_set) return 0;
    out->set = 1;
    out->strict_transfer_range_values =
        d->camera_exif_strict_transfer_range_values;
    out->strict_gray_curve_endpoints =
        d->camera_exif_strict_gray_curve_endpoints;
    out->strict_transfer_endpoints =
        d->camera_exif_strict_transfer_endpoints;
    out->exif_frames = d->camera_exif_ext26_frames;
    out->rejected_encodes = d->camera_exif_ext26_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext26(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext26_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase32: ext27 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext27(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext27 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_per_channel_bits != 0 &&
         in->strict_per_channel_bits != 1) ||
        (in->strict_gray_density_values != 0 &&
         in->strict_gray_density_values != 1) ||
        (in->strict_usercomment_codepoints != 0 &&
         in->strict_usercomment_codepoints != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_per_channel_bits &&
        !in->strict_gray_density_values &&
        !in->strict_usercomment_codepoints)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext27_set = 1;
    d->camera_exif_strict_per_channel_bits =
        in->strict_per_channel_bits;
    d->camera_exif_strict_gray_density_values =
        in->strict_gray_density_values;
    d->camera_exif_strict_usercomment_codepoints =
        in->strict_usercomment_codepoints;
    d->camera_exif_ext27_frames = 0;
    d->camera_exif_ext27_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext27(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext27 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext27_set) return 0;
    out->set = 1;
    out->strict_per_channel_bits =
        d->camera_exif_strict_per_channel_bits;
    out->strict_gray_density_values =
        d->camera_exif_strict_gray_density_values;
    out->strict_usercomment_codepoints =
        d->camera_exif_strict_usercomment_codepoints;
    out->exif_frames = d->camera_exif_ext27_frames;
    out->rejected_encodes = d->camera_exif_ext27_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext27(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext27_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase33: ext28 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext28(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext28 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_alpha_channel_bits != 0 &&
         in->strict_alpha_channel_bits != 1) ||
        (in->strict_xmlpacket_semantics != 0 &&
         in->strict_xmlpacket_semantics != 1) ||
        (in->strict_icc_header_semantics != 0 &&
         in->strict_icc_header_semantics != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_alpha_channel_bits &&
        !in->strict_xmlpacket_semantics &&
        !in->strict_icc_header_semantics)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext28_set = 1;
    d->camera_exif_strict_alpha_channel_bits =
        in->strict_alpha_channel_bits;
    d->camera_exif_strict_xmlpacket_semantics =
        in->strict_xmlpacket_semantics;
    d->camera_exif_strict_icc_header_semantics =
        in->strict_icc_header_semantics;
    d->camera_exif_ext28_frames = 0;
    d->camera_exif_ext28_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext28(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext28 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext28_set) return 0;
    out->set = 1;
    out->strict_alpha_channel_bits =
        d->camera_exif_strict_alpha_channel_bits;
    out->strict_xmlpacket_semantics =
        d->camera_exif_strict_xmlpacket_semantics;
    out->strict_icc_header_semantics =
        d->camera_exif_strict_icc_header_semantics;
    out->exif_frames = d->camera_exif_ext28_frames;
    out->rejected_encodes = d->camera_exif_ext28_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext28(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext28_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase34: ext29 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext29(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext29 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_structure != 0 &&
         in->strict_makernote_structure != 1) ||
        (in->strict_xmp_attributes != 0 &&
         in->strict_xmp_attributes != 1) ||
        (in->strict_icc_header_extended != 0 &&
         in->strict_icc_header_extended != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_structure &&
        !in->strict_xmp_attributes &&
        !in->strict_icc_header_extended)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext29_set = 1;
    d->camera_exif_strict_makernote_structure =
        in->strict_makernote_structure;
    d->camera_exif_strict_xmp_attributes =
        in->strict_xmp_attributes;
    d->camera_exif_strict_icc_header_extended =
        in->strict_icc_header_extended;
    d->camera_exif_ext29_frames = 0;
    d->camera_exif_ext29_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext29(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext29 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext29_set) return 0;
    out->set = 1;
    out->strict_makernote_structure =
        d->camera_exif_strict_makernote_structure;
    out->strict_xmp_attributes =
        d->camera_exif_strict_xmp_attributes;
    out->strict_icc_header_extended =
        d->camera_exif_strict_icc_header_extended;
    out->exif_frames = d->camera_exif_ext29_frames;
    out->rejected_encodes = d->camera_exif_ext29_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext29(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext29_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase35: ext30 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext30(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext30 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_source_exposure_times != 0 &&
         in->strict_source_exposure_times != 1) ||
        (in->strict_xmp_attr_values != 0 &&
         in->strict_xmp_attr_values != 1) ||
        (in->strict_icc_datetime != 0 &&
         in->strict_icc_datetime != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_source_exposure_times &&
        !in->strict_xmp_attr_values &&
        !in->strict_icc_datetime)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext30_set = 1;
    d->camera_exif_strict_source_exposure_times =
        in->strict_source_exposure_times;
    d->camera_exif_strict_xmp_attr_values =
        in->strict_xmp_attr_values;
    d->camera_exif_strict_icc_datetime =
        in->strict_icc_datetime;
    d->camera_exif_ext30_frames = 0;
    d->camera_exif_ext30_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext30(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext30 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext30_set) return 0;
    out->set = 1;
    out->strict_source_exposure_times =
        d->camera_exif_strict_source_exposure_times;
    out->strict_xmp_attr_values =
        d->camera_exif_strict_xmp_attr_values;
    out->strict_icc_datetime =
        d->camera_exif_strict_icc_datetime;
    out->exif_frames = d->camera_exif_ext30_frames;
    out->rejected_encodes = d->camera_exif_ext30_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext30(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext30_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase36: ext31 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext31(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext31 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_xmp_element_content != 0 &&
         in->strict_xmp_element_content != 1) ||
        (in->strict_makernote_entries != 0 &&
         in->strict_makernote_entries != 1) ||
        (in->strict_strip_tile_frame_geometry != 0 &&
         in->strict_strip_tile_frame_geometry != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_xmp_element_content &&
        !in->strict_makernote_entries &&
        !in->strict_strip_tile_frame_geometry)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext31_set = 1;
    d->camera_exif_strict_xmp_element_content =
        in->strict_xmp_element_content;
    d->camera_exif_strict_makernote_entries =
        in->strict_makernote_entries;
    d->camera_exif_strict_strip_tile_frame_geometry =
        in->strict_strip_tile_frame_geometry;
    d->camera_exif_ext31_frames = 0;
    d->camera_exif_ext31_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext31(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext31 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext31_set) return 0;
    out->set = 1;
    out->strict_xmp_element_content =
        d->camera_exif_strict_xmp_element_content;
    out->strict_makernote_entries =
        d->camera_exif_strict_makernote_entries;
    out->strict_strip_tile_frame_geometry =
        d->camera_exif_strict_strip_tile_frame_geometry;
    out->exif_frames = d->camera_exif_ext31_frames;
    out->rejected_encodes = d->camera_exif_ext31_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext31(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext31_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase37: ext32 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext32(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext32 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_xmp_namespace_dupattr != 0 &&
         in->strict_xmp_namespace_dupattr != 1) ||
        (in->strict_icc_tag_table != 0 &&
         in->strict_icc_tag_table != 1) ||
        (in->strict_strip_tile_exact_coverage != 0 &&
         in->strict_strip_tile_exact_coverage != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_xmp_namespace_dupattr &&
        !in->strict_icc_tag_table &&
        !in->strict_strip_tile_exact_coverage)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext32_set = 1;
    d->camera_exif_strict_xmp_namespace_dupattr =
        in->strict_xmp_namespace_dupattr;
    d->camera_exif_strict_icc_tag_table =
        in->strict_icc_tag_table;
    d->camera_exif_strict_strip_tile_exact_coverage =
        in->strict_strip_tile_exact_coverage;
    d->camera_exif_ext32_frames = 0;
    d->camera_exif_ext32_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext32(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext32 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext32_set) return 0;
    out->set = 1;
    out->strict_xmp_namespace_dupattr =
        d->camera_exif_strict_xmp_namespace_dupattr;
    out->strict_icc_tag_table =
        d->camera_exif_strict_icc_tag_table;
    out->strict_strip_tile_exact_coverage =
        d->camera_exif_strict_strip_tile_exact_coverage;
    out->exif_frames = d->camera_exif_ext32_frames;
    out->rejected_encodes = d->camera_exif_ext32_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext32(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext32_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase38: ext33 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext33(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext33 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_icc_tag_semantics != 0 &&
         in->strict_icc_tag_semantics != 1) ||
        (in->strict_transfer_channel_match != 0 &&
         in->strict_transfer_channel_match != 1) ||
        (in->strict_makernote_vendor_header != 0 &&
         in->strict_makernote_vendor_header != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_icc_tag_semantics &&
        !in->strict_transfer_channel_match &&
        !in->strict_makernote_vendor_header)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext33_set = 1;
    d->camera_exif_strict_icc_tag_semantics =
        in->strict_icc_tag_semantics;
    d->camera_exif_strict_transfer_channel_match =
        in->strict_transfer_channel_match;
    d->camera_exif_strict_makernote_vendor_header =
        in->strict_makernote_vendor_header;
    d->camera_exif_ext33_frames = 0;
    d->camera_exif_ext33_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext33(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext33 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext33_set) return 0;
    out->set = 1;
    out->strict_icc_tag_semantics =
        d->camera_exif_strict_icc_tag_semantics;
    out->strict_transfer_channel_match =
        d->camera_exif_strict_transfer_channel_match;
    out->strict_makernote_vendor_header =
        d->camera_exif_strict_makernote_vendor_header;
    out->exif_frames = d->camera_exif_ext33_frames;
    out->rejected_encodes = d->camera_exif_ext33_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext33(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext33_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase39: ext34 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext34(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext34 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_vendor_entries != 0 &&
         in->strict_makernote_vendor_entries != 1) ||
        (in->strict_icc_mluc_records != 0 &&
         in->strict_icc_mluc_records != 1) ||
        (in->strict_jpeg_proc_linkage != 0 &&
         in->strict_jpeg_proc_linkage != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_vendor_entries &&
        !in->strict_icc_mluc_records &&
        !in->strict_jpeg_proc_linkage)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext34_set = 1;
    d->camera_exif_strict_makernote_vendor_entries =
        in->strict_makernote_vendor_entries;
    d->camera_exif_strict_icc_mluc_records =
        in->strict_icc_mluc_records;
    d->camera_exif_strict_jpeg_proc_linkage =
        in->strict_jpeg_proc_linkage;
    d->camera_exif_ext34_frames = 0;
    d->camera_exif_ext34_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext34(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext34 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext34_set) return 0;
    out->set = 1;
    out->strict_makernote_vendor_entries =
        d->camera_exif_strict_makernote_vendor_entries;
    out->strict_icc_mluc_records =
        d->camera_exif_strict_icc_mluc_records;
    out->strict_jpeg_proc_linkage =
        d->camera_exif_strict_jpeg_proc_linkage;
    out->exif_frames = d->camera_exif_ext34_frames;
    out->rejected_encodes = d->camera_exif_ext34_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext34(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext34_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase40: ext35 set/get/clear (校验口径见头文件) */
static int uk_dv_exif_ext35_blocks_ok(uint32_t count,
                                      const uint32_t *lens,
                                      const uint8_t data[4][64]) {
    uint32_t i, j;
    if (count > 4) return 0;
    for (i = 0; i < 4; i++) {
        if (i < count) {
            if (!lens[i] || lens[i] > 64) return 0;
            for (j = lens[i]; j < 64; j++)
                if (data[i][j]) return 0; /* len 后须零 */
        } else {
            if (lens[i]) return 0; /* count 后 len 须零 */
            for (j = 0; j < 64; j++)
                if (data[i][j]) return 0; /* count 后数据须零 */
        }
    }
    return 1;
}
static int uk_dv_exif_ext35_table_ok(uint32_t len,
                                     const uint8_t *data,
                                     uint32_t cap) {
    uint32_t i;
    if (len > cap) return 0;
    for (i = len; i < cap; i++)
        if (data[i]) return 0; /* len 后须零 */
    return 1;
}
int uk_dv_camera_set_exif_ext35(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext35 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if (!uk_dv_exif_ext35_blocks_ok(in->strip_count, in->strip_len,
                                    in->strip_data) ||
        !uk_dv_exif_ext35_blocks_ok(in->tile_count, in->tile_len,
                                    in->tile_data) ||
        !uk_dv_exif_ext35_table_ok(in->jpeg_tables_len,
                                   in->jpeg_tables, 256) ||
        !uk_dv_exif_ext35_table_ok(in->jpeg_q_len,
                                   in->jpeg_q_tables, 128) ||
        !uk_dv_exif_ext35_table_ok(in->jpeg_dc_len,
                                   in->jpeg_dc_tables, 128) ||
        !uk_dv_exif_ext35_table_ok(in->jpeg_ac_len,
                                   in->jpeg_ac_tables, 128))
        return -UK_DV_EINVAL; /* 域/尾零违例不入账 */
    if (!in->strip_count && !in->tile_count &&
        !in->jpeg_tables_len && !in->jpeg_q_len &&
        !in->jpeg_dc_len && !in->jpeg_ac_len)
        return -UK_DV_EINVAL; /* 至少一项在场 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext35_set = 1;
    d->camera_exif_strip_count = in->strip_count;
    memcpy(d->camera_exif_strip_len, in->strip_len,
           sizeof(d->camera_exif_strip_len));
    memcpy(d->camera_exif_strip_data, in->strip_data,
           sizeof(d->camera_exif_strip_data));
    d->camera_exif_tile_count = in->tile_count;
    memcpy(d->camera_exif_tile_len, in->tile_len,
           sizeof(d->camera_exif_tile_len));
    memcpy(d->camera_exif_tile_data, in->tile_data,
           sizeof(d->camera_exif_tile_data));
    d->camera_exif_jpeg_tables_len = in->jpeg_tables_len;
    memcpy(d->camera_exif_jpeg_tables, in->jpeg_tables,
           sizeof(d->camera_exif_jpeg_tables));
    d->camera_exif_jpeg_q_len = in->jpeg_q_len;
    memcpy(d->camera_exif_jpeg_q_tables, in->jpeg_q_tables,
           sizeof(d->camera_exif_jpeg_q_tables));
    d->camera_exif_jpeg_dc_len = in->jpeg_dc_len;
    memcpy(d->camera_exif_jpeg_dc_tables, in->jpeg_dc_tables,
           sizeof(d->camera_exif_jpeg_dc_tables));
    d->camera_exif_jpeg_ac_len = in->jpeg_ac_len;
    memcpy(d->camera_exif_jpeg_ac_tables, in->jpeg_ac_tables,
           sizeof(d->camera_exif_jpeg_ac_tables));
    d->camera_exif_ext35_frames = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext35(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext35 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext35_set) return 0;
    out->set = 1;
    out->strip_count = d->camera_exif_strip_count;
    memcpy(out->strip_len, d->camera_exif_strip_len,
           sizeof(out->strip_len));
    memcpy(out->strip_data, d->camera_exif_strip_data,
           sizeof(out->strip_data));
    out->tile_count = d->camera_exif_tile_count;
    memcpy(out->tile_len, d->camera_exif_tile_len,
           sizeof(out->tile_len));
    memcpy(out->tile_data, d->camera_exif_tile_data,
           sizeof(out->tile_data));
    out->jpeg_tables_len = d->camera_exif_jpeg_tables_len;
    memcpy(out->jpeg_tables, d->camera_exif_jpeg_tables,
           sizeof(out->jpeg_tables));
    out->jpeg_q_len = d->camera_exif_jpeg_q_len;
    memcpy(out->jpeg_q_tables, d->camera_exif_jpeg_q_tables,
           sizeof(out->jpeg_q_tables));
    out->jpeg_dc_len = d->camera_exif_jpeg_dc_len;
    memcpy(out->jpeg_dc_tables, d->camera_exif_jpeg_dc_tables,
           sizeof(out->jpeg_dc_tables));
    out->jpeg_ac_len = d->camera_exif_jpeg_ac_len;
    memcpy(out->jpeg_ac_tables, d->camera_exif_jpeg_ac_tables,
           sizeof(out->jpeg_ac_tables));
    out->exif_frames = d->camera_exif_ext35_frames;
    return 0;
}
int uk_dv_camera_clear_exif_ext35(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext35_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase41: ext36 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext36(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext36 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_strip_tile_data_geometry != 0 &&
         in->strict_strip_tile_data_geometry != 1) ||
        (in->strict_jpeg_table_structure != 0 &&
         in->strict_jpeg_table_structure != 1) ||
        (in->strict_jpeg_table_proc_linkage != 0 &&
         in->strict_jpeg_table_proc_linkage != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_strip_tile_data_geometry &&
        !in->strict_jpeg_table_structure &&
        !in->strict_jpeg_table_proc_linkage)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext36_set = 1;
    d->camera_exif_strict_strip_tile_data_geometry =
        in->strict_strip_tile_data_geometry;
    d->camera_exif_strict_jpeg_table_structure =
        in->strict_jpeg_table_structure;
    d->camera_exif_strict_jpeg_table_proc_linkage =
        in->strict_jpeg_table_proc_linkage;
    d->camera_exif_ext36_frames = 0;
    d->camera_exif_ext36_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext36(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext36 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext36_set) return 0;
    out->set = 1;
    out->strict_strip_tile_data_geometry =
        d->camera_exif_strict_strip_tile_data_geometry;
    out->strict_jpeg_table_structure =
        d->camera_exif_strict_jpeg_table_structure;
    out->strict_jpeg_table_proc_linkage =
        d->camera_exif_strict_jpeg_table_proc_linkage;
    out->exif_frames = d->camera_exif_ext36_frames;
    out->rejected_encodes = d->camera_exif_ext36_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext36(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext36_clear_state(d); /* 真删单源 */
    return 0;
}


/* DEVICE-HAL phase42: ext37 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext37(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext37 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_jpeg_table_encoder_match != 0 &&
         in->strict_jpeg_table_encoder_match != 1) ||
        (in->strict_jpeg_table_presence_complete != 0 &&
         in->strict_jpeg_table_presence_complete != 1) ||
        (in->strict_strip_tile_byte_total_match != 0 &&
         in->strict_strip_tile_byte_total_match != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_jpeg_table_encoder_match &&
        !in->strict_jpeg_table_presence_complete &&
        !in->strict_strip_tile_byte_total_match)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext37_set = 1;
    d->camera_exif_strict_jpeg_table_encoder_match =
        in->strict_jpeg_table_encoder_match;
    d->camera_exif_strict_jpeg_table_presence_complete =
        in->strict_jpeg_table_presence_complete;
    d->camera_exif_strict_strip_tile_byte_total_match =
        in->strict_strip_tile_byte_total_match;
    d->camera_exif_ext37_frames = 0;
    d->camera_exif_ext37_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext37(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext37 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext37_set) return 0;
    out->set = 1;
    out->strict_jpeg_table_encoder_match =
        d->camera_exif_strict_jpeg_table_encoder_match;
    out->strict_jpeg_table_presence_complete =
        d->camera_exif_strict_jpeg_table_presence_complete;
    out->strict_strip_tile_byte_total_match =
        d->camera_exif_strict_strip_tile_byte_total_match;
    out->exif_frames = d->camera_exif_ext37_frames;
    out->rejected_encodes = d->camera_exif_ext37_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext37(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext37_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase43: ext38 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext38(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext38 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_strip_tile_content_match != 0 &&
         in->strict_strip_tile_content_match != 1) ||
        (in->strict_jpeg_ac_full_table_stream != 0 &&
         in->strict_jpeg_ac_full_table_stream != 1) ||
        (in->strict_jpeg_stream_huffman_pair_complete != 0 &&
         in->strict_jpeg_stream_huffman_pair_complete != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_strip_tile_content_match &&
        !in->strict_jpeg_ac_full_table_stream &&
        !in->strict_jpeg_stream_huffman_pair_complete)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext38_set = 1;
    d->camera_exif_strict_strip_tile_content_match =
        in->strict_strip_tile_content_match;
    d->camera_exif_strict_jpeg_ac_full_table_stream =
        in->strict_jpeg_ac_full_table_stream;
    d->camera_exif_strict_jpeg_stream_huffman_pair_complete =
        in->strict_jpeg_stream_huffman_pair_complete;
    d->camera_exif_ext38_frames = 0;
    d->camera_exif_ext38_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext38(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext38 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext38_set) return 0;
    out->set = 1;
    out->strict_strip_tile_content_match =
        d->camera_exif_strict_strip_tile_content_match;
    out->strict_jpeg_ac_full_table_stream =
        d->camera_exif_strict_jpeg_ac_full_table_stream;
    out->strict_jpeg_stream_huffman_pair_complete =
        d->camera_exif_strict_jpeg_stream_huffman_pair_complete;
    out->exif_frames = d->camera_exif_ext38_frames;
    out->rejected_encodes = d->camera_exif_ext38_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext38(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext38_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase44: ext39 set/get/clear (校验口径见头文件) */
static int uk_dv_exif_ext39_blocks_ok(uint32_t count,
                                      const uint32_t *lens,
                                      const uint8_t data[4][256]) {
    uint32_t i, j;
    if (count > 4) return 0;
    for (i = 0; i < 4; i++) {
        if (i < count) {
            if (!lens[i] || lens[i] > 256) return 0;
            for (j = lens[i]; j < 256; j++)
                if (data[i][j]) return 0; /* len 后须零 */
        } else {
            if (lens[i]) return 0; /* count 后 len 须零 */
            for (j = 0; j < 256; j++)
                if (data[i][j]) return 0; /* count 后数据须零 */
        }
    }
    return 1;
}
int uk_dv_camera_set_exif_ext39(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext39 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_six_segment_stream_complete != 0 &&
         in->strict_six_segment_stream_complete != 1) ||
        (in->strict_ac_full_table_direct != 0 &&
         in->strict_ac_full_table_direct != 1) ||
        (in->strict_large_content_match != 0 &&
         in->strict_large_content_match != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!uk_dv_exif_ext39_blocks_ok(in->strip_count, in->strip_len,
                                    in->strip_data) ||
        !uk_dv_exif_ext39_blocks_ok(in->tile_count, in->tile_len,
                                    in->tile_data) ||
        !uk_dv_exif_ext35_table_ok(in->jpeg_tables_len,
                                   in->jpeg_tables, 1024) ||
        !uk_dv_exif_ext35_table_ok(in->jpeg_q_len,
                                   in->jpeg_q_tables, 256) ||
        !uk_dv_exif_ext35_table_ok(in->jpeg_dc_len,
                                   in->jpeg_dc_tables, 256) ||
        !uk_dv_exif_ext35_table_ok(in->jpeg_ac_len,
                                   in->jpeg_ac_tables, 256))
        return -UK_DV_EINVAL; /* 域/尾零违例不入账 */
    if (!in->strip_count && !in->tile_count &&
        !in->jpeg_tables_len && !in->jpeg_q_len &&
        !in->jpeg_dc_len && !in->jpeg_ac_len)
        return -UK_DV_EINVAL; /* 至少一项数据在场 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext39_set = 1;
    d->camera_exif_big_strip_count = in->strip_count;
    memcpy(d->camera_exif_big_strip_len, in->strip_len,
           sizeof(d->camera_exif_big_strip_len));
    memcpy(d->camera_exif_big_strip_data, in->strip_data,
           sizeof(d->camera_exif_big_strip_data));
    d->camera_exif_big_tile_count = in->tile_count;
    memcpy(d->camera_exif_big_tile_len, in->tile_len,
           sizeof(d->camera_exif_big_tile_len));
    memcpy(d->camera_exif_big_tile_data, in->tile_data,
           sizeof(d->camera_exif_big_tile_data));
    d->camera_exif_big_jpeg_tables_len = in->jpeg_tables_len;
    memcpy(d->camera_exif_big_jpeg_tables, in->jpeg_tables,
           sizeof(d->camera_exif_big_jpeg_tables));
    d->camera_exif_big_jpeg_q_len = in->jpeg_q_len;
    memcpy(d->camera_exif_big_jpeg_q_tables, in->jpeg_q_tables,
           sizeof(d->camera_exif_big_jpeg_q_tables));
    d->camera_exif_big_jpeg_dc_len = in->jpeg_dc_len;
    memcpy(d->camera_exif_big_jpeg_dc_tables, in->jpeg_dc_tables,
           sizeof(d->camera_exif_big_jpeg_dc_tables));
    d->camera_exif_big_jpeg_ac_len = in->jpeg_ac_len;
    memcpy(d->camera_exif_big_jpeg_ac_tables, in->jpeg_ac_tables,
           sizeof(d->camera_exif_big_jpeg_ac_tables));
    d->camera_exif_strict_six_segment_stream_complete =
        in->strict_six_segment_stream_complete;
    d->camera_exif_strict_ac_full_table_direct =
        in->strict_ac_full_table_direct;
    d->camera_exif_strict_large_content_match =
        in->strict_large_content_match;
    d->camera_exif_ext39_frames = 0;
    d->camera_exif_ext39_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext39(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext39 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext39_set) return 0;
    out->set = 1;
    out->strip_count = d->camera_exif_big_strip_count;
    memcpy(out->strip_len, d->camera_exif_big_strip_len,
           sizeof(out->strip_len));
    memcpy(out->strip_data, d->camera_exif_big_strip_data,
           sizeof(out->strip_data));
    out->tile_count = d->camera_exif_big_tile_count;
    memcpy(out->tile_len, d->camera_exif_big_tile_len,
           sizeof(out->tile_len));
    memcpy(out->tile_data, d->camera_exif_big_tile_data,
           sizeof(out->tile_data));
    out->jpeg_tables_len = d->camera_exif_big_jpeg_tables_len;
    memcpy(out->jpeg_tables, d->camera_exif_big_jpeg_tables,
           sizeof(out->jpeg_tables));
    out->jpeg_q_len = d->camera_exif_big_jpeg_q_len;
    memcpy(out->jpeg_q_tables, d->camera_exif_big_jpeg_q_tables,
           sizeof(out->jpeg_q_tables));
    out->jpeg_dc_len = d->camera_exif_big_jpeg_dc_len;
    memcpy(out->jpeg_dc_tables, d->camera_exif_big_jpeg_dc_tables,
           sizeof(out->jpeg_dc_tables));
    out->jpeg_ac_len = d->camera_exif_big_jpeg_ac_len;
    memcpy(out->jpeg_ac_tables, d->camera_exif_big_jpeg_ac_tables,
           sizeof(out->jpeg_ac_tables));
    out->strict_six_segment_stream_complete =
        d->camera_exif_strict_six_segment_stream_complete;
    out->strict_ac_full_table_direct =
        d->camera_exif_strict_ac_full_table_direct;
    out->strict_large_content_match =
        d->camera_exif_strict_large_content_match;
    out->exif_frames = d->camera_exif_ext39_frames;
    out->rejected_encodes = d->camera_exif_ext39_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext39(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext39_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase45: ext40 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext40(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext40 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_jis_x0212_present != 0 &&
         in->strict_jis_x0212_present != 1) ||
        (in->strict_ext39_tile_content_match != 0 &&
         in->strict_ext39_tile_content_match != 1) ||
        (in->strict_ext39_mixed_content_match != 0 &&
         in->strict_ext39_mixed_content_match != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_jis_x0212_present &&
        !in->strict_ext39_tile_content_match &&
        !in->strict_ext39_mixed_content_match)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext40_set = 1;
    d->camera_exif_strict_jis_x0212_present =
        in->strict_jis_x0212_present;
    d->camera_exif_strict_ext39_tile_content_match =
        in->strict_ext39_tile_content_match;
    d->camera_exif_strict_ext39_mixed_content_match =
        in->strict_ext39_mixed_content_match;
    d->camera_exif_ext40_frames = 0;
    d->camera_exif_ext40_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext40(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext40 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext40_set) return 0;
    out->set = 1;
    out->strict_jis_x0212_present =
        d->camera_exif_strict_jis_x0212_present;
    out->strict_ext39_tile_content_match =
        d->camera_exif_strict_ext39_tile_content_match;
    out->strict_ext39_mixed_content_match =
        d->camera_exif_strict_ext39_mixed_content_match;
    out->exif_frames = d->camera_exif_ext40_frames;
    out->rejected_encodes = d->camera_exif_ext40_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext40(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext40_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase46: ext41 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext41(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext41 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_jis_halfwidth_katakana_present != 0 &&
         in->strict_jis_halfwidth_katakana_present != 1) ||
        (in->strict_jis_x0212_halfwidth_coexist != 0 &&
         in->strict_jis_x0212_halfwidth_coexist != 1) ||
        (in->strict_ext39_strip_content_match != 0 &&
         in->strict_ext39_strip_content_match != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_jis_halfwidth_katakana_present &&
        !in->strict_jis_x0212_halfwidth_coexist &&
        !in->strict_ext39_strip_content_match)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext41_set = 1;
    d->camera_exif_strict_jis_halfwidth_katakana_present =
        in->strict_jis_halfwidth_katakana_present;
    d->camera_exif_strict_jis_x0212_halfwidth_coexist =
        in->strict_jis_x0212_halfwidth_coexist;
    d->camera_exif_strict_ext39_strip_content_match =
        in->strict_ext39_strip_content_match;
    d->camera_exif_ext41_frames = 0;
    d->camera_exif_ext41_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext41(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext41 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext41_set) return 0;
    out->set = 1;
    out->strict_jis_halfwidth_katakana_present =
        d->camera_exif_strict_jis_halfwidth_katakana_present;
    out->strict_jis_x0212_halfwidth_coexist =
        d->camera_exif_strict_jis_x0212_halfwidth_coexist;
    out->strict_ext39_strip_content_match =
        d->camera_exif_strict_ext39_strip_content_match;
    out->exif_frames = d->camera_exif_ext41_frames;
    out->rejected_encodes = d->camera_exif_ext41_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext41(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext41_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase47: ext42 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext42(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext42 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_jis_roman_present != 0 &&
         in->strict_jis_roman_present != 1) ||
        (in->strict_jis_roman_yen_overline != 0 &&
         in->strict_jis_roman_yen_overline != 1) ||
        (in->strict_jis_x0212_allocated_rows != 0 &&
         in->strict_jis_x0212_allocated_rows != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_jis_roman_present &&
        !in->strict_jis_roman_yen_overline &&
        !in->strict_jis_x0212_allocated_rows)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext42_set = 1;
    d->camera_exif_strict_jis_roman_present =
        in->strict_jis_roman_present;
    d->camera_exif_strict_jis_roman_yen_overline =
        in->strict_jis_roman_yen_overline;
    d->camera_exif_strict_jis_x0212_allocated_rows =
        in->strict_jis_x0212_allocated_rows;
    d->camera_exif_ext42_frames = 0;
    d->camera_exif_ext42_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext42(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext42 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext42_set) return 0;
    out->set = 1;
    out->strict_jis_roman_present =
        d->camera_exif_strict_jis_roman_present;
    out->strict_jis_roman_yen_overline =
        d->camera_exif_strict_jis_roman_yen_overline;
    out->strict_jis_x0212_allocated_rows =
        d->camera_exif_strict_jis_x0212_allocated_rows;
    out->exif_frames = d->camera_exif_ext42_frames;
    out->rejected_encodes = d->camera_exif_ext42_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext42(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext42_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase48: ext43 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext43(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext43 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_jis_roman_halfwidth_coexist != 0 &&
         in->strict_jis_roman_halfwidth_coexist != 1) ||
        (in->strict_jis_x0212_allocated_points != 0 &&
         in->strict_jis_x0212_allocated_points != 1) ||
        (in->strict_icc_header_tail != 0 &&
         in->strict_icc_header_tail != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_jis_roman_halfwidth_coexist &&
        !in->strict_jis_x0212_allocated_points &&
        !in->strict_icc_header_tail)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext43_set = 1;
    d->camera_exif_strict_jis_roman_halfwidth_coexist =
        in->strict_jis_roman_halfwidth_coexist;
    d->camera_exif_strict_jis_x0212_allocated_points =
        in->strict_jis_x0212_allocated_points;
    d->camera_exif_strict_icc_header_tail =
        in->strict_icc_header_tail;
    d->camera_exif_ext43_frames = 0;
    d->camera_exif_ext43_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext43(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext43 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext43_set) return 0;
    out->set = 1;
    out->strict_jis_roman_halfwidth_coexist =
        d->camera_exif_strict_jis_roman_halfwidth_coexist;
    out->strict_jis_x0212_allocated_points =
        d->camera_exif_strict_jis_x0212_allocated_points;
    out->strict_icc_header_tail =
        d->camera_exif_strict_icc_header_tail;
    out->exif_frames = d->camera_exif_ext43_frames;
    out->rejected_encodes = d->camera_exif_ext43_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext43(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext43_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase49: ext44 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext44(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext44 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_private_semantics != 0 &&
         in->strict_makernote_private_semantics != 1) ||
        (in->strict_icc_chad_a2b_b2a != 0 &&
         in->strict_icc_chad_a2b_b2a != 1) ||
        (in->strict_jis_four_state_coexist != 0 &&
         in->strict_jis_four_state_coexist != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_private_semantics &&
        !in->strict_icc_chad_a2b_b2a &&
        !in->strict_jis_four_state_coexist)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext44_set = 1;
    d->camera_exif_strict_makernote_private_semantics =
        in->strict_makernote_private_semantics;
    d->camera_exif_strict_icc_chad_a2b_b2a =
        in->strict_icc_chad_a2b_b2a;
    d->camera_exif_strict_jis_four_state_coexist =
        in->strict_jis_four_state_coexist;
    d->camera_exif_ext44_frames = 0;
    d->camera_exif_ext44_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext44(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext44 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext44_set) return 0;
    out->set = 1;
    out->strict_makernote_private_semantics =
        d->camera_exif_strict_makernote_private_semantics;
    out->strict_icc_chad_a2b_b2a =
        d->camera_exif_strict_icc_chad_a2b_b2a;
    out->strict_jis_four_state_coexist =
        d->camera_exif_strict_jis_four_state_coexist;
    out->exif_frames = d->camera_exif_ext44_frames;
    out->rejected_encodes = d->camera_exif_ext44_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext44(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext44_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase50: ext45 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext45(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext45 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_undefined_composite != 0 &&
         in->strict_makernote_undefined_composite != 1) ||
        (in->strict_icc_mab_clut_matrix != 0 &&
         in->strict_icc_mab_clut_matrix != 1) ||
        (in->strict_jis_four_state_order_repeat != 0 &&
         in->strict_jis_four_state_order_repeat != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_undefined_composite &&
        !in->strict_icc_mab_clut_matrix &&
        !in->strict_jis_four_state_order_repeat)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext45_set = 1;
    d->camera_exif_strict_makernote_undefined_composite =
        in->strict_makernote_undefined_composite;
    d->camera_exif_strict_icc_mab_clut_matrix =
        in->strict_icc_mab_clut_matrix;
    d->camera_exif_strict_jis_four_state_order_repeat =
        in->strict_jis_four_state_order_repeat;
    d->camera_exif_ext45_frames = 0;
    d->camera_exif_ext45_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext45(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext45 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext45_set) return 0;
    out->set = 1;
    out->strict_makernote_undefined_composite =
        d->camera_exif_strict_makernote_undefined_composite;
    out->strict_icc_mab_clut_matrix =
        d->camera_exif_strict_icc_mab_clut_matrix;
    out->strict_jis_four_state_order_repeat =
        d->camera_exif_strict_jis_four_state_order_repeat;
    out->exif_frames = d->camera_exif_ext45_frames;
    out->rejected_encodes = d->camera_exif_ext45_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext45(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext45_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase51: ext46 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext46(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext46 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_composite_enum_ranges != 0 &&
         in->strict_makernote_composite_enum_ranges != 1) ||
        (in->strict_icc_mab_curve_clut_corners != 0 &&
         in->strict_icc_mab_curve_clut_corners != 1) ||
        (in->strict_jis_segment_limits_ascii_mix != 0 &&
         in->strict_jis_segment_limits_ascii_mix != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_composite_enum_ranges &&
        !in->strict_icc_mab_curve_clut_corners &&
        !in->strict_jis_segment_limits_ascii_mix)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext46_set = 1;
    d->camera_exif_strict_makernote_composite_enum_ranges =
        in->strict_makernote_composite_enum_ranges;
    d->camera_exif_strict_icc_mab_curve_clut_corners =
        in->strict_icc_mab_curve_clut_corners;
    d->camera_exif_strict_jis_segment_limits_ascii_mix =
        in->strict_jis_segment_limits_ascii_mix;
    d->camera_exif_ext46_frames = 0;
    d->camera_exif_ext46_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext46(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext46 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext46_set) return 0;
    out->set = 1;
    out->strict_makernote_composite_enum_ranges =
        d->camera_exif_strict_makernote_composite_enum_ranges;
    out->strict_icc_mab_curve_clut_corners =
        d->camera_exif_strict_icc_mab_curve_clut_corners;
    out->strict_jis_segment_limits_ascii_mix =
        d->camera_exif_strict_jis_segment_limits_ascii_mix;
    out->exif_frames = d->camera_exif_ext46_frames;
    out->rejected_encodes = d->camera_exif_ext46_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext46(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext46_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase52: ext47 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext47(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext47 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_named_enum != 0 &&
         in->strict_makernote_canon_named_enum != 1) ||
        (in->strict_icc_curve_samples_clut_edges != 0 &&
         in->strict_icc_curve_samples_clut_edges != 1) ||
        (in->strict_jis_ascii_roman_yen_overline_mix != 0 &&
         in->strict_jis_ascii_roman_yen_overline_mix != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_named_enum &&
        !in->strict_icc_curve_samples_clut_edges &&
        !in->strict_jis_ascii_roman_yen_overline_mix)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext47_set = 1;
    d->camera_exif_strict_makernote_canon_named_enum =
        in->strict_makernote_canon_named_enum;
    d->camera_exif_strict_icc_curve_samples_clut_edges =
        in->strict_icc_curve_samples_clut_edges;
    d->camera_exif_strict_jis_ascii_roman_yen_overline_mix =
        in->strict_jis_ascii_roman_yen_overline_mix;
    d->camera_exif_ext47_frames = 0;
    d->camera_exif_ext47_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext47(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext47 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext47_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_named_enum =
        d->camera_exif_strict_makernote_canon_named_enum;
    out->strict_icc_curve_samples_clut_edges =
        d->camera_exif_strict_icc_curve_samples_clut_edges;
    out->strict_jis_ascii_roman_yen_overline_mix =
        d->camera_exif_strict_jis_ascii_roman_yen_overline_mix;
    out->exif_frames = d->camera_exif_ext47_frames;
    out->rejected_encodes = d->camera_exif_ext47_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext47(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext47_clear_state(d); /* 真删单源 */
    return 0;
}
/* DEVICE-HAL phase53: ext48 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext48(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext48 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_shot_af_named_enum != 0 &&
         in->strict_makernote_canon_shot_af_named_enum != 1) ||
        (in->strict_icc_matrix_curve_clut_interior != 0 &&
         in->strict_icc_matrix_curve_clut_interior != 1) ||
        (in->strict_jis_roman_full_byte_domain != 0 &&
         in->strict_jis_roman_full_byte_domain != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_shot_af_named_enum &&
        !in->strict_icc_matrix_curve_clut_interior &&
        !in->strict_jis_roman_full_byte_domain)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext48_set = 1;
    d->camera_exif_strict_makernote_canon_shot_af_named_enum =
        in->strict_makernote_canon_shot_af_named_enum;
    d->camera_exif_strict_icc_matrix_curve_clut_interior =
        in->strict_icc_matrix_curve_clut_interior;
    d->camera_exif_strict_jis_roman_full_byte_domain =
        in->strict_jis_roman_full_byte_domain;
    d->camera_exif_ext48_frames = 0;
    d->camera_exif_ext48_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext48(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext48 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext48_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_shot_af_named_enum =
        d->camera_exif_strict_makernote_canon_shot_af_named_enum;
    out->strict_icc_matrix_curve_clut_interior =
        d->camera_exif_strict_icc_matrix_curve_clut_interior;
    out->strict_jis_roman_full_byte_domain =
        d->camera_exif_strict_jis_roman_full_byte_domain;
    out->exif_frames = d->camera_exif_ext48_frames;
    out->rejected_encodes = d->camera_exif_ext48_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext48(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext48_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase54: ext49 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext49(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext49 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_shot_af_coexist_named != 0 &&
         in->strict_makernote_canon_shot_af_coexist_named != 1) ||
        (in->strict_icc_full_chain_composite != 0 &&
         in->strict_icc_full_chain_composite != 1) ||
        (in->strict_jis_roman_byte_coverage != 0 &&
         in->strict_jis_roman_byte_coverage != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_shot_af_coexist_named &&
        !in->strict_icc_full_chain_composite &&
        !in->strict_jis_roman_byte_coverage)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext49_set = 1;
    d->camera_exif_strict_makernote_canon_shot_af_coexist_named =
        in->strict_makernote_canon_shot_af_coexist_named;
    d->camera_exif_strict_icc_full_chain_composite =
        in->strict_icc_full_chain_composite;
    d->camera_exif_strict_jis_roman_byte_coverage =
        in->strict_jis_roman_byte_coverage;
    d->camera_exif_ext49_frames = 0;
    d->camera_exif_ext49_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext49(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext49 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext49_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_shot_af_coexist_named =
        d->camera_exif_strict_makernote_canon_shot_af_coexist_named;
    out->strict_icc_full_chain_composite =
        d->camera_exif_strict_icc_full_chain_composite;
    out->strict_jis_roman_byte_coverage =
        d->camera_exif_strict_jis_roman_byte_coverage;
    out->exif_frames = d->camera_exif_ext49_frames;
    out->rejected_encodes = d->camera_exif_ext49_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext49(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext49_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase55: ext50 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext50(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext50 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_sony_nikon_named_enum != 0 &&
         in->strict_makernote_sony_nikon_named_enum != 1) ||
        (in->strict_icc_full_chain_pointwise != 0 &&
         in->strict_icc_full_chain_pointwise != 1) ||
        (in->strict_jis_roman_class_coverage != 0 &&
         in->strict_jis_roman_class_coverage != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_sony_nikon_named_enum &&
        !in->strict_icc_full_chain_pointwise &&
        !in->strict_jis_roman_class_coverage)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext50_set = 1;
    d->camera_exif_strict_makernote_sony_nikon_named_enum =
        in->strict_makernote_sony_nikon_named_enum;
    d->camera_exif_strict_icc_full_chain_pointwise =
        in->strict_icc_full_chain_pointwise;
    d->camera_exif_strict_jis_roman_class_coverage =
        in->strict_jis_roman_class_coverage;
    d->camera_exif_ext50_frames = 0;
    d->camera_exif_ext50_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext50(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext50 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext50_set) return 0;
    out->set = 1;
    out->strict_makernote_sony_nikon_named_enum =
        d->camera_exif_strict_makernote_sony_nikon_named_enum;
    out->strict_icc_full_chain_pointwise =
        d->camera_exif_strict_icc_full_chain_pointwise;
    out->strict_jis_roman_class_coverage =
        d->camera_exif_strict_jis_roman_class_coverage;
    out->exif_frames = d->camera_exif_ext50_frames;
    out->rejected_encodes = d->camera_exif_ext50_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext50(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext50_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase56: ext51 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext51(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext51 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_enum != 0 &&
         in->strict_makernote_other_named_enum != 1) ||
        (in->strict_icc_full_chain_channel_points != 0 &&
         in->strict_icc_full_chain_channel_points != 1) ||
        (in->strict_jis_roman_class_coverage4 != 0 &&
         in->strict_jis_roman_class_coverage4 != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_enum &&
        !in->strict_icc_full_chain_channel_points &&
        !in->strict_jis_roman_class_coverage4)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext51_set = 1;
    d->camera_exif_strict_makernote_other_named_enum =
        in->strict_makernote_other_named_enum;
    d->camera_exif_strict_icc_full_chain_channel_points =
        in->strict_icc_full_chain_channel_points;
    d->camera_exif_strict_jis_roman_class_coverage4 =
        in->strict_jis_roman_class_coverage4;
    d->camera_exif_ext51_frames = 0;
    d->camera_exif_ext51_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext51(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext51 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext51_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_enum =
        d->camera_exif_strict_makernote_other_named_enum;
    out->strict_icc_full_chain_channel_points =
        d->camera_exif_strict_icc_full_chain_channel_points;
    out->strict_jis_roman_class_coverage4 =
        d->camera_exif_strict_jis_roman_class_coverage4;
    out->exif_frames = d->camera_exif_ext51_frames;
    out->rejected_encodes = d->camera_exif_ext51_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext51(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext51_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase57: ext52 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext52(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext52 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_unique != 0 &&
         in->strict_makernote_other_named_unique != 1) ||
        (in->strict_icc_full_chain_endpoint_points != 0 &&
         in->strict_icc_full_chain_endpoint_points != 1) ||
        (in->strict_jis_halfwidth_class_account != 0 &&
         in->strict_jis_halfwidth_class_account != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_unique &&
        !in->strict_icc_full_chain_endpoint_points &&
        !in->strict_jis_halfwidth_class_account)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext52_set = 1;
    d->camera_exif_strict_makernote_other_named_unique =
        in->strict_makernote_other_named_unique;
    d->camera_exif_strict_icc_full_chain_endpoint_points =
        in->strict_icc_full_chain_endpoint_points;
    d->camera_exif_strict_jis_halfwidth_class_account =
        in->strict_jis_halfwidth_class_account;
    d->camera_exif_ext52_frames = 0;
    d->camera_exif_ext52_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext52(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext52 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext52_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_unique =
        d->camera_exif_strict_makernote_other_named_unique;
    out->strict_icc_full_chain_endpoint_points =
        d->camera_exif_strict_icc_full_chain_endpoint_points;
    out->strict_jis_halfwidth_class_account =
        d->camera_exif_strict_jis_halfwidth_class_account;
    out->exif_frames = d->camera_exif_ext52_frames;
    out->rejected_encodes = d->camera_exif_ext52_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext52(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext52_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase58: ext53 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext53(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext53 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_tag_order != 0 &&
         in->strict_makernote_other_named_tag_order != 1) ||
        (in->strict_icc_four_channel_points != 0 &&
         in->strict_icc_four_channel_points != 1) ||
        (in->strict_jis_halfwidth_class_account2 != 0 &&
         in->strict_jis_halfwidth_class_account2 != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_tag_order &&
        !in->strict_icc_four_channel_points &&
        !in->strict_jis_halfwidth_class_account2)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext53_set = 1;
    d->camera_exif_strict_makernote_other_named_tag_order =
        in->strict_makernote_other_named_tag_order;
    d->camera_exif_strict_icc_four_channel_points =
        in->strict_icc_four_channel_points;
    d->camera_exif_strict_jis_halfwidth_class_account2 =
        in->strict_jis_halfwidth_class_account2;
    d->camera_exif_ext53_frames = 0;
    d->camera_exif_ext53_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext53(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext53 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext53_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_tag_order =
        d->camera_exif_strict_makernote_other_named_tag_order;
    out->strict_icc_four_channel_points =
        d->camera_exif_strict_icc_four_channel_points;
    out->strict_jis_halfwidth_class_account2 =
        d->camera_exif_strict_jis_halfwidth_class_account2;
    out->exif_frames = d->camera_exif_ext53_frames;
    out->rejected_encodes = d->camera_exif_ext53_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext53(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext53_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase59: ext54 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext54(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext54 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_value_order != 0 &&
         in->strict_makernote_other_named_value_order != 1) ||
        (in->strict_icc_four_channel_output_points != 0 &&
         in->strict_icc_four_channel_output_points != 1) ||
        (in->strict_jis_halfwidth_class_account3 != 0 &&
         in->strict_jis_halfwidth_class_account3 != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_value_order &&
        !in->strict_icc_four_channel_output_points &&
        !in->strict_jis_halfwidth_class_account3)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext54_set = 1;
    d->camera_exif_strict_makernote_other_named_value_order =
        in->strict_makernote_other_named_value_order;
    d->camera_exif_strict_icc_four_channel_output_points =
        in->strict_icc_four_channel_output_points;
    d->camera_exif_strict_jis_halfwidth_class_account3 =
        in->strict_jis_halfwidth_class_account3;
    d->camera_exif_ext54_frames = 0;
    d->camera_exif_ext54_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext54(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext54 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext54_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_value_order =
        d->camera_exif_strict_makernote_other_named_value_order;
    out->strict_icc_four_channel_output_points =
        d->camera_exif_strict_icc_four_channel_output_points;
    out->strict_jis_halfwidth_class_account3 =
        d->camera_exif_strict_jis_halfwidth_class_account3;
    out->exif_frames = d->camera_exif_ext54_frames;
    out->rejected_encodes = d->camera_exif_ext54_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext54(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext54_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase60: ext55 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext55(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext55 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_value_strict_order != 0 &&
         in->strict_makernote_other_named_value_strict_order != 1) ||
        (in->strict_icc_four_channel_input_points != 0 &&
         in->strict_icc_four_channel_input_points != 1) ||
        (in->strict_jis_halfwidth_range_endpoints != 0 &&
         in->strict_jis_halfwidth_range_endpoints != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_value_strict_order &&
        !in->strict_icc_four_channel_input_points &&
        !in->strict_jis_halfwidth_range_endpoints)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext55_set = 1;
    d->camera_exif_strict_makernote_other_named_value_strict_order =
        in->strict_makernote_other_named_value_strict_order;
    d->camera_exif_strict_icc_four_channel_input_points =
        in->strict_icc_four_channel_input_points;
    d->camera_exif_strict_jis_halfwidth_range_endpoints =
        in->strict_jis_halfwidth_range_endpoints;
    d->camera_exif_ext55_frames = 0;
    d->camera_exif_ext55_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext55(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext55 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext55_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_value_strict_order =
        d->camera_exif_strict_makernote_other_named_value_strict_order;
    out->strict_icc_four_channel_input_points =
        d->camera_exif_strict_icc_four_channel_input_points;
    out->strict_jis_halfwidth_range_endpoints =
        d->camera_exif_strict_jis_halfwidth_range_endpoints;
    out->exif_frames = d->camera_exif_ext55_frames;
    out->rejected_encodes = d->camera_exif_ext55_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext55(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext55_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase61: ext56 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext56(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext56 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_value_step != 0 &&
         in->strict_makernote_other_named_value_step != 1) ||
        (in->strict_icc_four_channel_m_points != 0 &&
         in->strict_icc_four_channel_m_points != 1) ||
        (in->strict_jis_halfwidth_endpoint_order != 0 &&
         in->strict_jis_halfwidth_endpoint_order != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_value_step &&
        !in->strict_icc_four_channel_m_points &&
        !in->strict_jis_halfwidth_endpoint_order)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext56_set = 1;
    d->camera_exif_strict_makernote_other_named_value_step =
        in->strict_makernote_other_named_value_step;
    d->camera_exif_strict_icc_four_channel_m_points =
        in->strict_icc_four_channel_m_points;
    d->camera_exif_strict_jis_halfwidth_endpoint_order =
        in->strict_jis_halfwidth_endpoint_order;
    d->camera_exif_ext56_frames = 0;
    d->camera_exif_ext56_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext56(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext56 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext56_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_value_step =
        d->camera_exif_strict_makernote_other_named_value_step;
    out->strict_icc_four_channel_m_points =
        d->camera_exif_strict_icc_four_channel_m_points;
    out->strict_jis_halfwidth_endpoint_order =
        d->camera_exif_strict_jis_halfwidth_endpoint_order;
    out->exif_frames = d->camera_exif_ext56_frames;
    out->rejected_encodes = d->camera_exif_ext56_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext56(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext56_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase62: ext57 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext57(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext57 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_value_step_bound != 0 &&
         in->strict_makernote_other_named_value_step_bound != 1) ||
        (in->strict_icc_four_channel_a_points != 0 &&
         in->strict_icc_four_channel_a_points != 1) ||
        (in->strict_jis_halfwidth_endpoint_span != 0 &&
         in->strict_jis_halfwidth_endpoint_span != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_value_step_bound &&
        !in->strict_icc_four_channel_a_points &&
        !in->strict_jis_halfwidth_endpoint_span)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext57_set = 1;
    d->camera_exif_strict_makernote_other_named_value_step_bound =
        in->strict_makernote_other_named_value_step_bound;
    d->camera_exif_strict_icc_four_channel_a_points =
        in->strict_icc_four_channel_a_points;
    d->camera_exif_strict_jis_halfwidth_endpoint_span =
        in->strict_jis_halfwidth_endpoint_span;
    d->camera_exif_ext57_frames = 0;
    d->camera_exif_ext57_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext57(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext57 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext57_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_value_step_bound =
        d->camera_exif_strict_makernote_other_named_value_step_bound;
    out->strict_icc_four_channel_a_points =
        d->camera_exif_strict_icc_four_channel_a_points;
    out->strict_jis_halfwidth_endpoint_span =
        d->camera_exif_strict_jis_halfwidth_endpoint_span;
    out->exif_frames = d->camera_exif_ext57_frames;
    out->rejected_encodes = d->camera_exif_ext57_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext57(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext57_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase63: ext58 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext58(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext58 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_value_step_exact != 0 &&
         in->strict_makernote_other_named_value_step_exact != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage != 0 &&
         in->strict_icc_four_channel_curve_width_linkage != 1) ||
        (in->strict_jis_halfwidth_endpoint_span_tight != 0 &&
         in->strict_jis_halfwidth_endpoint_span_tight != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_value_step_exact &&
        !in->strict_icc_four_channel_curve_width_linkage &&
        !in->strict_jis_halfwidth_endpoint_span_tight)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext58_set = 1;
    d->camera_exif_strict_makernote_other_named_value_step_exact =
        in->strict_makernote_other_named_value_step_exact;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage =
        in->strict_icc_four_channel_curve_width_linkage;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_tight =
        in->strict_jis_halfwidth_endpoint_span_tight;
    d->camera_exif_ext58_frames = 0;
    d->camera_exif_ext58_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext58(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext58 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext58_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_value_step_exact =
        d->camera_exif_strict_makernote_other_named_value_step_exact;
    out->strict_icc_four_channel_curve_width_linkage =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage;
    out->strict_jis_halfwidth_endpoint_span_tight =
        d->camera_exif_strict_jis_halfwidth_endpoint_span_tight;
    out->exif_frames = d->camera_exif_ext58_frames;
    out->rejected_encodes = d->camera_exif_ext58_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext58(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext58_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase64: ext59 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext59(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext59 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_value_step_exact_first_zero != 0 &&
         in->strict_makernote_other_named_value_step_exact_first_zero != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_eighth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_eighth != 1) ||
        (in->strict_jis_halfwidth_endpoint_span_tighter != 0 &&
         in->strict_jis_halfwidth_endpoint_span_tighter != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_value_step_exact_first_zero &&
        !in->strict_icc_four_channel_curve_width_linkage_eighth &&
        !in->strict_jis_halfwidth_endpoint_span_tighter)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext59_set = 1;
    d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero =
        in->strict_makernote_other_named_value_step_exact_first_zero;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_eighth =
        in->strict_icc_four_channel_curve_width_linkage_eighth;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_tighter =
        in->strict_jis_halfwidth_endpoint_span_tighter;
    d->camera_exif_ext59_frames = 0;
    d->camera_exif_ext59_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext59(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext59 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext59_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_value_step_exact_first_zero =
        d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero;
    out->strict_icc_four_channel_curve_width_linkage_eighth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_eighth;
    out->strict_jis_halfwidth_endpoint_span_tighter =
        d->camera_exif_strict_jis_halfwidth_endpoint_span_tighter;
    out->exif_frames = d->camera_exif_ext59_frames;
    out->rejected_encodes = d->camera_exif_ext59_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext59(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext59_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase65: ext60 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext60(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext60 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_value_step_exact_first_zero_last_two_three != 0 &&
         in->strict_makernote_other_named_value_step_exact_first_zero_last_two_three != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_sixteenth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_sixteenth != 1) ||
        (in->strict_jis_halfwidth_endpoint_span_tightest != 0 &&
         in->strict_jis_halfwidth_endpoint_span_tightest != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_value_step_exact_first_zero_last_two_three &&
        !in->strict_icc_four_channel_curve_width_linkage_sixteenth &&
        !in->strict_jis_halfwidth_endpoint_span_tightest)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext60_set = 1;
    d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_two_three =
        in->strict_makernote_other_named_value_step_exact_first_zero_last_two_three;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixteenth =
        in->strict_icc_four_channel_curve_width_linkage_sixteenth;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_tightest =
        in->strict_jis_halfwidth_endpoint_span_tightest;
    d->camera_exif_ext60_frames = 0;
    d->camera_exif_ext60_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext60(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext60 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext60_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_value_step_exact_first_zero_last_two_three =
        d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_two_three;
    out->strict_icc_four_channel_curve_width_linkage_sixteenth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixteenth;
    out->strict_jis_halfwidth_endpoint_span_tightest =
        d->camera_exif_strict_jis_halfwidth_endpoint_span_tightest;
    out->exif_frames = d->camera_exif_ext60_frames;
    out->rejected_encodes = d->camera_exif_ext60_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext60(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext60_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase66: ext61 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext61(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext61 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_other_named_value_step_exact_first_zero_last_three != 0 &&
         in->strict_makernote_other_named_value_step_exact_first_zero_last_three != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_thirty_second != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_thirty_second != 1) ||
        (in->strict_jis_halfwidth_endpoint_span_at_most_two != 0 &&
         in->strict_jis_halfwidth_endpoint_span_at_most_two != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_other_named_value_step_exact_first_zero_last_three &&
        !in->strict_icc_four_channel_curve_width_linkage_thirty_second &&
        !in->strict_jis_halfwidth_endpoint_span_at_most_two)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext61_set = 1;
    d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_three =
        in->strict_makernote_other_named_value_step_exact_first_zero_last_three;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_second =
        in->strict_icc_four_channel_curve_width_linkage_thirty_second;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_at_most_two =
        in->strict_jis_halfwidth_endpoint_span_at_most_two;
    d->camera_exif_ext61_frames = 0;
    d->camera_exif_ext61_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext61(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext61 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext61_set) return 0;
    out->set = 1;
    out->strict_makernote_other_named_value_step_exact_first_zero_last_three =
        d->camera_exif_strict_makernote_other_named_value_step_exact_first_zero_last_three;
    out->strict_icc_four_channel_curve_width_linkage_thirty_second =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_second;
    out->strict_jis_halfwidth_endpoint_span_at_most_two =
        d->camera_exif_strict_jis_halfwidth_endpoint_span_at_most_two;
    out->exif_frames = d->camera_exif_ext61_frames;
    out->rejected_encodes = d->camera_exif_ext61_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext61(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext61_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase67: ext62 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext62(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext62 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_coexist_named != 0 &&
         in->strict_makernote_canon_three_composite_coexist_named != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_sixty_fourth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_sixty_fourth != 1) ||
        (in->strict_jis_halfwidth_endpoint_span_at_most_one != 0 &&
         in->strict_jis_halfwidth_endpoint_span_at_most_one != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_three_composite_coexist_named &&
        !in->strict_icc_four_channel_curve_width_linkage_sixty_fourth &&
        !in->strict_jis_halfwidth_endpoint_span_at_most_one)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext62_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_coexist_named =
        in->strict_makernote_canon_three_composite_coexist_named;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_fourth =
        in->strict_icc_four_channel_curve_width_linkage_sixty_fourth;
    d->camera_exif_strict_jis_halfwidth_endpoint_span_at_most_one =
        in->strict_jis_halfwidth_endpoint_span_at_most_one;
    d->camera_exif_ext62_frames = 0;
    d->camera_exif_ext62_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext62(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext62 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext62_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_coexist_named =
        d->camera_exif_strict_makernote_canon_three_composite_coexist_named;
    out->strict_icc_four_channel_curve_width_linkage_sixty_fourth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_fourth;
    out->strict_jis_halfwidth_endpoint_span_at_most_one =
        d->camera_exif_strict_jis_halfwidth_endpoint_span_at_most_one;
    out->exif_frames = d->camera_exif_ext62_frames;
    out->rejected_encodes = d->camera_exif_ext62_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext62(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext62_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase68: ext63 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext63(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext63 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_one_twenty_eighth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_one_twenty_eighth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven &&
        !in->strict_icc_four_channel_curve_width_linkage_one_twenty_eighth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext63_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven =
        in->strict_makernote_canon_three_composite_word_count_exact_seven;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_one_twenty_eighth =
        in->strict_icc_four_channel_curve_width_linkage_one_twenty_eighth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair =
        in->strict_jis_halfwidth_endpoint_leading_pair;
    d->camera_exif_ext63_frames = 0;
    d->camera_exif_ext63_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext63(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext63 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext63_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven;
    out->strict_icc_four_channel_curve_width_linkage_one_twenty_eighth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_one_twenty_eighth;
    out->strict_jis_halfwidth_endpoint_leading_pair =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair;
    out->exif_frames = d->camera_exif_ext63_frames;
    out->rejected_encodes = d->camera_exif_ext63_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext63(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext63_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase69: ext64 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext64(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext64 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_upper_three != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_upper_three != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct &&
        !in->strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_upper_three)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext64_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth =
        in->strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_three =
        in->strict_jis_halfwidth_endpoint_leading_pair_upper_three;
    d->camera_exif_ext64_frames = 0;
    d->camera_exif_ext64_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext64(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext64 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext64_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct;
    out->strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth;
    out->strict_jis_halfwidth_endpoint_leading_pair_upper_three =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_three;
    out->exif_frames = d->camera_exif_ext64_frames;
    out->rejected_encodes = d->camera_exif_ext64_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext64(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext64_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase70: ext65 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext65(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext65 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three &&
        !in->strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext65_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth =
        in->strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three =
        in->strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three;
    d->camera_exif_ext65_frames = 0;
    d->camera_exif_ext65_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext65(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext65 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext65_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three;
    out->strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth;
    out->strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three;
    out->exif_frames = d->camera_exif_ext65_frames;
    out->rejected_encodes = d->camera_exif_ext65_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext65(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext65_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase71: ext66 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext66(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext66 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four &&
        !in->strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext66_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth =
        in->strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff =
        in->strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff;
    d->camera_exif_ext66_frames = 0;
    d->camera_exif_ext66_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext66(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext66 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext66_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four;
    out->strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth;
    out->strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff;
    out->exif_frames = d->camera_exif_ext66_frames;
    out->rejected_encodes = d->camera_exif_ext66_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext66(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext66_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase72: ext67 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext67(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext67 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five &&
        !in->strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext67_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth =
        in->strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight =
        in->strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight;
    d->camera_exif_ext67_frames = 0;
    d->camera_exif_ext67_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext67(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext67 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext67_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five;
    out->strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth;
    out->strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight;
    out->exif_frames = d->camera_exif_ext67_frames;
    out->rejected_encodes = d->camera_exif_ext67_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext67(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext67_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase73: ext68 set/get/clear (校验口径见头文件) */
int uk_dv_camera_set_exif_ext68(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext68 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two != 1))
        return -UK_DV_EINVAL; /* 开关仅 0/1 */
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six &&
        !in->strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two)
        return -UK_DV_EINVAL; /* 至少一严格面开启 */
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e; /* REAL 无宿主/无权限不入账 */
    if (e == 1) return -UK_DV_ENOSYS; /* 无宿主元数据回调不冒充 */
    d->camera_exif_ext68_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth =
        in->strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two =
        in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two;
    d->camera_exif_ext68_frames = 0;
    d->camera_exif_ext68_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext68(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext68 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext68_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six;
    out->strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth;
    out->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two;
    out->exif_frames = d->camera_exif_ext68_frames;
    out->rejected_encodes = d->camera_exif_ext68_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext68(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext68_clear_state(d); /* 真删单源 */
    return 0;
}

/* DEVICE-HAL phase74: ext69 set/get/clear */
int uk_dv_camera_set_exif_ext69(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext69 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff != 1))
        return -UK_DV_EINVAL;
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct &&
        !in->strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff)
        return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (e == 1) return -UK_DV_ENOSYS;
    d->camera_exif_ext69_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second =
        in->strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff =
        in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff;
    d->camera_exif_ext69_frames = 0;
    d->camera_exif_ext69_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext69(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext69 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext69_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct;
    out->strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second;
    out->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff;
    out->exif_frames = d->camera_exif_ext69_frames;
    out->rejected_encodes = d->camera_exif_ext69_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext69(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext69_clear_state(d);
    return 0;
}

/* DEVICE-HAL phase75: ext70 set/get/clear */
int uk_dv_camera_set_exif_ext70(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext70 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper != 1))
        return -UK_DV_EINVAL;
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct &&
        !in->strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper)
        return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (e == 1) return -UK_DV_ENOSYS;
    d->camera_exif_ext70_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth =
        in->strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper =
        in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper;
    d->camera_exif_ext70_frames = 0;
    d->camera_exif_ext70_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext70(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext70 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext70_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct;
    out->strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth;
    out->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper;
    out->exif_frames = d->camera_exif_ext70_frames;
    out->rejected_encodes = d->camera_exif_ext70_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext70(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext70_clear_state(d);
    return 0;
}

/* DEVICE-HAL phase76: ext71 set/get/clear */
int uk_dv_camera_set_exif_ext71(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext71 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit != 1))
        return -UK_DV_EINVAL;
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct &&
        !in->strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit)
        return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (e == 1) return -UK_DV_ENOSYS;
    d->camera_exif_ext71_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth =
        in->strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit =
        in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit;
    d->camera_exif_ext71_frames = 0;
    d->camera_exif_ext71_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext71(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext71 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext71_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct;
    out->strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth;
    out->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit;
    out->exif_frames = d->camera_exif_ext71_frames;
    out->rejected_encodes = d->camera_exif_ext71_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext71(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext71_clear_state(d);
    return 0;
}

/* DEVICE-HAL phase77: ext72 set/get/clear */
int uk_dv_camera_set_exif_ext72(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext72 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four != 1))
        return -UK_DV_EINVAL;
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct &&
        !in->strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four)
        return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (e == 1) return -UK_DV_ENOSYS;
    d->camera_exif_ext72_set = 1;
    d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct;
    d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth =
        in->strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth;
    d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four =
        in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four;
    d->camera_exif_ext72_frames = 0;
    d->camera_exif_ext72_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext72(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext72 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext72_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct =
        d->camera_exif_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct;
    out->strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth =
        d->camera_exif_strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth;
    out->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four =
        d->camera_exif_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four;
    out->exif_frames = d->camera_exif_ext72_frames;
    out->rejected_encodes = d->camera_exif_ext72_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext72(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext72_clear_state(d);
    return 0;
}

/* DEVICE-HAL phase78: ext73 set/get/clear */
int uk_dv_camera_set_exif_ext73(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext73 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_zero != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_zero != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two != 1))
        return -UK_DV_EINVAL;
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct &&
        !in->strict_icc_four_channel_curve_width_linkage_zero &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two)
        return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (e == 1) return -UK_DV_ENOSYS;
    d->camera_exif_ext73_set = 1;
    d->camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct;
    d->camera_strict_icc_four_channel_curve_width_linkage_zero =
        in->strict_icc_four_channel_curve_width_linkage_zero;
    d->camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two =
        in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two;
    d->camera_exif_ext73_frames = 0;
    d->camera_exif_ext73_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext73(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext73 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext73_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct =
        d->camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct;
    out->strict_icc_four_channel_curve_width_linkage_zero =
        d->camera_strict_icc_four_channel_curve_width_linkage_zero;
    out->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two =
        d->camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two;
    out->exif_frames = d->camera_exif_ext73_frames;
    out->rejected_encodes = d->camera_exif_ext73_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext73(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext73_clear_state(d);
    return 0;
}

/* DEVICE-HAL phase79: ext74 set/get/clear */
int uk_dv_camera_set_exif_ext74(uk_dv *d, uint32_t cam_id,
                                const uk_dv_camera_exif_ext74 *in) {
    int e;
    if (!d || !in || d->camera_open != (int32_t)cam_id)
        return -UK_DV_EINVAL;
    if ((in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct != 0 &&
         in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct != 1) ||
        (in->strict_icc_four_channel_curve_width_linkage_zero_curv_only != 0 &&
         in->strict_icc_four_channel_curve_width_linkage_zero_curv_only != 1) ||
        (in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three != 0 &&
         in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three != 1))
        return -UK_DV_EINVAL;
    if (!in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct &&
        !in->strict_icc_four_channel_curve_width_linkage_zero_curv_only &&
        !in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three)
        return -UK_DV_EINVAL;
    e = uk_dv_effective(d, UK_DV_CAMERA);
    if (e < 0) return e;
    if (e == 1) return -UK_DV_ENOSYS;
    d->camera_exif_ext74_set = 1;
    d->camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct =
        in->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct;
    d->camera_strict_icc_four_channel_curve_width_linkage_zero_curv_only =
        in->strict_icc_four_channel_curve_width_linkage_zero_curv_only;
    d->camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three =
        in->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three;
    d->camera_exif_ext74_frames = 0;
    d->camera_exif_ext74_rejected = 0;
    return 0;
}
int uk_dv_camera_get_exif_ext74(uk_dv *d, uint32_t cam_id,
                                uk_dv_camera_exif_ext74 *out) {
    int open;
    if (!d || !out) return -UK_DV_EINVAL;
    memset(out, 0, sizeof(*out));
    open = d->camera_open == (int32_t)cam_id;
    if (!open || !d->camera_exif_ext74_set) return 0;
    out->set = 1;
    out->strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct =
        d->camera_strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct;
    out->strict_icc_four_channel_curve_width_linkage_zero_curv_only =
        d->camera_strict_icc_four_channel_curve_width_linkage_zero_curv_only;
    out->strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three =
        d->camera_strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three;
    out->exif_frames = d->camera_exif_ext74_frames;
    out->rejected_encodes = d->camera_exif_ext74_rejected;
    return 0;
}
int uk_dv_camera_clear_exif_ext74(uk_dv *d, uint32_t cam_id) {
    if (!d || d->camera_open != (int32_t)cam_id) return -UK_DV_EINVAL;
    uk_dv_exif_ext74_clear_state(d);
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
            d->camera_exif_ext19_set ||
            d->camera_exif_ext20_set ||
            d->camera_exif_ext21_set ||
            d->camera_exif_ext22_set ||
            d->camera_exif_ext23_set ||
            d->camera_exif_ext24_set ||
            d->camera_exif_ext25_set ||
            d->camera_exif_ext26_set ||
            d->camera_exif_ext27_set ||
            d->camera_exif_ext28_set ||
            d->camera_exif_ext29_set ||
            d->camera_exif_ext30_set ||
            d->camera_exif_ext31_set ||
            d->camera_exif_ext32_set ||
            d->camera_exif_ext33_set ||
            d->camera_exif_ext34_set ||
            d->camera_exif_ext35_set ||
            d->camera_exif_ext36_set ||
            d->camera_exif_ext37_set ||
            d->camera_exif_ext38_set ||
            d->camera_exif_ext39_set ||
            d->camera_exif_ext40_set ||
            d->camera_exif_ext41_set ||
            d->camera_exif_ext42_set ||
            d->camera_exif_ext43_set ||
            d->camera_exif_ext44_set ||
            d->camera_exif_ext45_set ||
            d->camera_exif_ext46_set ||
            d->camera_exif_ext47_set ||
            d->camera_exif_ext48_set ||
            d->camera_exif_ext49_set ||
            d->camera_exif_ext50_set ||
            d->camera_exif_ext51_set ||
            d->camera_exif_ext52_set ||
            d->camera_exif_ext53_set ||
            d->camera_exif_ext54_set ||
            d->camera_exif_ext55_set ||
            d->camera_exif_ext56_set ||
            d->camera_exif_ext57_set ||
            d->camera_exif_ext58_set ||
            d->camera_exif_ext59_set ||
            d->camera_exif_ext60_set ||
            d->camera_exif_ext61_set ||
            d->camera_exif_ext62_set ||
            d->camera_exif_ext63_set ||
            d->camera_exif_ext64_set ||
            d->camera_exif_ext65_set ||
            d->camera_exif_ext66_set ||
            d->camera_exif_ext67_set ||
            d->camera_exif_ext68_set ||
            d->camera_exif_ext69_set ||
            d->camera_exif_ext70_set ||
            d->camera_exif_ext71_set ||
            d->camera_exif_ext72_set ||
            d->camera_exif_ext73_set ||
            d->camera_exif_ext74_set)
            return -UK_DV_ENOSYS; /* DEVICE-HAL phase6-79 同面 */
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
        /* DEVICE-HAL phase26: 联动违例响亮拒, 不产出不一致
         * APP1, rejected 计数、帧不计数 */
        if (d->camera_exif_ext21_set &&
            !uk_dv_exif_ext21_consistent(d, w, h)) {
            d->camera_exif_ext21_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase27: 光度/色彩联动违例同口径响亮拒 */
        if (d->camera_exif_ext22_set &&
            !uk_dv_exif_ext22_consistent(d)) {
            d->camera_exif_ext22_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase28: 调色板/平面/位深值域违例同口径响亮拒 */
        if (d->camera_exif_ext23_set &&
            !uk_dv_exif_ext23_consistent(d)) {
            d->camera_exif_ext23_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase29: 复数/未定义/值域违例同口径响亮拒 */
        if (d->camera_exif_ext24_set &&
            !uk_dv_exif_ext24_consistent(d)) {
            d->camera_exif_ext24_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase30: 响应曲线联动违例同口径响亮拒 */
        if (d->camera_exif_ext25_set &&
            !uk_dv_exif_ext25_consistent(d)) {
            d->camera_exif_ext25_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase31: 响应曲线数值违例同口径响亮拒 */
        if (d->camera_exif_ext26_set &&
            !uk_dv_exif_ext26_consistent(d)) {
            d->camera_exif_ext26_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase32: 逐通道/密度/码点违例同口径响亮拒 */
        if (d->camera_exif_ext27_set &&
            !uk_dv_exif_ext27_consistent(d)) {
            d->camera_exif_ext27_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase33: alpha/XMP/ICC 违例同口径响亮拒 */
        if (d->camera_exif_ext28_set &&
            !uk_dv_exif_ext28_consistent(d)) {
            d->camera_exif_ext28_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase34: MakerNote/XMP/ICC扩展违例同口径响亮拒 */
        if (d->camera_exif_ext29_set &&
            !uk_dv_exif_ext29_consistent(d)) {
            d->camera_exif_ext29_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase35: 合成曝光/XMP值/ICC日期违例同口径响亮拒 */
        if (d->camera_exif_ext30_set &&
            !uk_dv_exif_ext30_consistent(d)) {
            d->camera_exif_ext30_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase36: XMP元素/MakerNote条目/几何违例同口径响亮拒 */
        if (d->camera_exif_ext31_set &&
            !uk_dv_exif_ext31_consistent(d, w, h)) {
            d->camera_exif_ext31_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase37: XMP命名空间/ICC tag表/整除覆盖违例同口径响亮拒 */
        if (d->camera_exif_ext32_set &&
            !uk_dv_exif_ext32_consistent(d, w, h)) {
            d->camera_exif_ext32_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase38: ICC语义/单通道/厂商头违例同口径响亮拒 */
        if (d->camera_exif_ext33_set &&
            !uk_dv_exif_ext33_consistent(d)) {
            d->camera_exif_ext33_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase39: 厂商条目/mluc/JPEG过程违例同口径响亮拒 */
        if (d->camera_exif_ext34_set &&
            !uk_dv_exif_ext34_consistent(d)) {
            d->camera_exif_ext34_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase41: 几何/表结构/表过程违例同口径响亮拒 */
        if (d->camera_exif_ext36_set &&
            !uk_dv_exif_ext36_consistent(d, w, h)) {
            d->camera_exif_ext36_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase42: 表对拍/完整在场违例同口径响亮拒 */
        if (d->camera_exif_ext37_set &&
            !uk_dv_exif_ext37_consistent(d)) {
            d->camera_exif_ext37_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase43: AC全表流/对完整/内容在场违例响亮拒 */
        if (d->camera_exif_ext38_set &&
            !uk_dv_exif_ext38_consistent(d)) {
            d->camera_exif_ext38_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase44: 六段完整/AC全表直声明/内容
         * 在场/与 ext35 互斥违例响亮拒 */
        if (d->camera_exif_ext39_set &&
            !uk_dv_exif_ext39_consistent(d)) {
            d->camera_exif_ext39_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase45: X0212 在场/瓷砖独占/混合
         * 在场违例响亮拒 */
        if (d->camera_exif_ext40_set &&
            !uk_dv_exif_ext40_consistent(d)) {
            d->camera_exif_ext40_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase46: 半角片假名在场/共存/条带独占
         * 在场违例响亮拒 */
        if (d->camera_exif_ext41_set &&
            !uk_dv_exif_ext41_consistent(d)) {
            d->camera_exif_ext41_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase47: 罗马字在场/日元上划线/X0212
         * 已分配行违例响亮拒 */
        if (d->camera_exif_ext42_set &&
            !uk_dv_exif_ext42_consistent(d)) {
            d->camera_exif_ext42_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase48: 罗马字半角共存/X0212位级/
         * ICC头尾违例响亮拒 */
        if (d->camera_exif_ext43_set &&
            !uk_dv_exif_ext43_consistent(d)) {
            d->camera_exif_ext43_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase49: 私有语义/chad-A2B-B2A/四态
         * 违例响亮拒 */
        if (d->camera_exif_ext44_set &&
            !uk_dv_exif_ext44_consistent(d)) {
            d->camera_exif_ext44_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase50: 复合/CLUT/顺序违例响亮拒 */
        if (d->camera_exif_ext45_set &&
            !uk_dv_exif_ext45_consistent(d)) {
            d->camera_exif_ext45_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase51: 枚举/单调角点/段长违例响亮拒 */
        if (d->camera_exif_ext46_set &&
            !uk_dv_exif_ext46_consistent(d)) {
            d->camera_exif_ext46_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase52: 命名/采样全边/混排违例响亮拒 */
        if (d->camera_exif_ext47_set &&
            !uk_dv_exif_ext47_consistent(d)) {
            d->camera_exif_ext47_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase53: ShotAF/复合内线/全域违例响亮拒 */
        if (d->camera_exif_ext48_set &&
            !uk_dv_exif_ext48_consistent(d)) {
            d->camera_exif_ext48_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase54: 双复合/全链/覆盖违例响亮拒 */
        if (d->camera_exif_ext49_set &&
            !uk_dv_exif_ext49_consistent(d)) {
            d->camera_exif_ext49_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase55: SonyNikon/逐点/逐类违例响亮拒 */
        if (d->camera_exif_ext50_set &&
            !uk_dv_exif_ext50_consistent(d)) {
            d->camera_exif_ext50_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase56: 其余厂商/异点/逐类四违例响亮拒 */
        if (d->camera_exif_ext51_set &&
            !uk_dv_exif_ext51_consistent(d)) {
            d->camera_exif_ext51_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase57: 命名唯一/端点/半角类账违例响亮拒 */
        if (d->camera_exif_ext52_set &&
            !uk_dv_exif_ext52_consistent(d)) {
            d->camera_exif_ext52_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase58: tag升序/四通道/半角类账二违例响亮拒 */
        if (d->camera_exif_ext53_set &&
            !uk_dv_exif_ext53_consistent(d)) {
            d->camera_exif_ext53_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase59: 值序/四通道输出/半角类账三违例响亮拒 */
        if (d->camera_exif_ext54_set &&
            !uk_dv_exif_ext54_consistent(d)) {
            d->camera_exif_ext54_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase60: 值严格递增/四通道输入/半角端点违例响亮拒 */
        if (d->camera_exif_ext55_set &&
            !uk_dv_exif_ext55_consistent(d)) {
            d->camera_exif_ext55_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase61: 值步长/四通道M/半角端点序违例响亮拒 */
        if (d->camera_exif_ext56_set &&
            !uk_dv_exif_ext56_consistent(d)) {
            d->camera_exif_ext56_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase62: 步长上界/四通道A/半角端点间距违例响亮拒 */
        if (d->camera_exif_ext57_set &&
            !uk_dv_exif_ext57_consistent(d)) {
            d->camera_exif_ext57_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase63: 步长恰一/界宽联动/间距收紧违例响亮拒 */
        if (d->camera_exif_ext58_set &&
            !uk_dv_exif_ext58_consistent(d)) {
            d->camera_exif_ext58_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase64: 步长恰一首值零/界宽联动收紧/间距再收紧违例响亮拒 */
        if (d->camera_exif_ext59_set &&
            !uk_dv_exif_ext59_consistent(d)) {
            d->camera_exif_ext59_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase65: 步长恰一首值零末值二三/界宽联动再收紧/间距再再收紧违例响亮拒 */
        if (d->camera_exif_ext60_set &&
            !uk_dv_exif_ext60_consistent(d)) {
            d->camera_exif_ext60_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase66: 步长恰一首值零末值恰三/界宽联动再再收紧/间距至多二违例响亮拒 */
        if (d->camera_exif_ext61_set &&
            !uk_dv_exif_ext61_consistent(d)) {
            d->camera_exif_ext61_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase67: Canon三复合/界宽联动再再再收紧/间距至多一违例响亮拒 */
        if (d->camera_exif_ext62_set &&
            !uk_dv_exif_ext62_consistent(d)) {
            d->camera_exif_ext62_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase68: Canon三复合字数恰七/界宽联动再再再再收紧/端点首对违例响亮拒 */
        if (d->camera_exif_ext63_set &&
            !uk_dv_exif_ext63_consistent(d)) {
            d->camera_exif_ext63_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase69: Canon三复合恰七字tag升序/界宽联动再再再再再收紧/端点首尾对违例响亮拒 */
        if (d->camera_exif_ext64_set &&
            !uk_dv_exif_ext64_consistent(d)) {
            d->camera_exif_ext64_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase70: Canon三复合恰七字两两Hamming至少三/界宽联动再再再再再再收紧/端点首对大写三数字三违例响亮拒 */
        if (d->camera_exif_ext65_set &&
            !uk_dv_exif_ext65_consistent(d)) {
            d->camera_exif_ext65_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase71: Canon三复合恰七字两两Hamming至少四/界宽联动再再再再再再再收紧/端点首对标点三取舍违例响亮拒 */
        if (d->camera_exif_ext66_set &&
            !uk_dv_exif_ext66_consistent(d)) {
            d->camera_exif_ext66_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase72: Canon三复合恰七字两两Hamming至少五/界宽联动再再再再再再再收紧/端点首对标点三标点恰三distinct恰八违例响亮拒 */
        if (d->camera_exif_ext67_set &&
            !uk_dv_exif_ext67_consistent(d)) {
            d->camera_exif_ext67_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase73: Canon三复合恰七字两两Hamming至少六/界宽联动再再再再再再再再收紧/端点首对类分布恰账违例响亮拒 */
        if (d->camera_exif_ext68_set &&
            !uk_dv_exif_ext68_consistent(d)) {
            d->camera_exif_ext68_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase74: Canon word-sum distinct/linkage eight-thousand/JIS class tradeoff violation loud reject */
        if (d->camera_exif_ext69_set &&
            !uk_dv_exif_ext69_consistent(d)) {
            d->camera_exif_ext69_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase75: Canon weighted-sum distinct/linkage sixteen-thousand/JIS class-order violation loud reject */
        if (d->camera_exif_ext70_set &&
            !uk_dv_exif_ext70_consistent(d)) {
            d->camera_exif_ext70_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase76: Canon squared-sum distinct/linkage thirty-two-thousand/JIS class-last-order violation loud reject */
        if (d->camera_exif_ext71_set &&
            !uk_dv_exif_ext71_consistent(d)) {
            d->camera_exif_ext71_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase77: Canon cubed-sum distinct/linkage sixty-five-thousand/JIS class-runs violation loud reject */
        if (d->camera_exif_ext72_set &&
            !uk_dv_exif_ext72_consistent(d)) {
            d->camera_exif_ext72_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase78: Canon fourth-power distinct/linkage zero/JIS final-run violation loud reject */
        if (d->camera_exif_ext73_set &&
            !uk_dv_exif_ext73_consistent(d)) {
            d->camera_exif_ext73_rejected++;
            return -UK_DV_EINVAL;
        }
        /* DEVICE-HAL phase79: Canon weighted-squared distinct/linkage zero curv-only/JIS first-run violation loud reject */
        if (d->camera_exif_ext74_set &&
            !uk_dv_exif_ext74_consistent(d)) {
            d->camera_exif_ext74_rejected++;
            return -UK_DV_EINVAL;
        }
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
                      d->camera_exif_ext19_set ||
                      d->camera_exif_ext20_set ||
                      d->camera_exif_ext21_set ||
                      d->camera_exif_ext22_set ||
                      d->camera_exif_ext23_set ||
                      d->camera_exif_ext24_set ||
                      d->camera_exif_ext25_set ||
                      d->camera_exif_ext26_set ||
                      d->camera_exif_ext27_set ||
                      d->camera_exif_ext28_set ||
                      d->camera_exif_ext29_set ||
                      d->camera_exif_ext30_set ||
                      d->camera_exif_ext31_set ||
                      d->camera_exif_ext32_set ||
                      d->camera_exif_ext33_set ||
                      d->camera_exif_ext34_set ||
                      d->camera_exif_ext35_set ||
                      d->camera_exif_ext36_set ||
                      d->camera_exif_ext37_set ||
                      d->camera_exif_ext38_set ||
                      d->camera_exif_ext39_set ||
                      d->camera_exif_ext40_set ||
                      d->camera_exif_ext41_set ||
                      d->camera_exif_ext42_set ||
                      d->camera_exif_ext43_set ||
                      d->camera_exif_ext44_set ||
                      d->camera_exif_ext45_set ||
                      d->camera_exif_ext46_set ||
                      d->camera_exif_ext47_set ||
                      d->camera_exif_ext48_set ||
                      d->camera_exif_ext49_set ||
                      d->camera_exif_ext50_set ||
                      d->camera_exif_ext51_set ||
                      d->camera_exif_ext52_set ||
                      d->camera_exif_ext53_set ||
                      d->camera_exif_ext54_set ||
                      d->camera_exif_ext55_set ||
                      d->camera_exif_ext56_set ||
                      d->camera_exif_ext57_set ||
                      d->camera_exif_ext58_set ||
                      d->camera_exif_ext59_set ||
                      d->camera_exif_ext60_set ||
                      d->camera_exif_ext61_set ||
                      d->camera_exif_ext62_set ||
                      d->camera_exif_ext63_set ||
                      d->camera_exif_ext64_set ||
                      d->camera_exif_ext65_set ||
                      d->camera_exif_ext66_set ||
                      d->camera_exif_ext67_set ||
                      d->camera_exif_ext68_set ||
                      d->camera_exif_ext69_set ||
                      d->camera_exif_ext70_set ||
                      d->camera_exif_ext71_set ||
                      d->camera_exif_ext72_set ||
                      d->camera_exif_ext73_set ||
                      d->camera_exif_ext74_set)) {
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
        /* DEVICE-HAL phase42: 条带/瓷砖字节总数编码后对拍
         * 熵扫描数据长, 违例不计数响亮拒 (out 内容不作数) */
        if (d->camera_exif_ext37_set &&
            d->camera_exif_strict_strip_tile_byte_total_match &&
            d->camera_exif_ext35_set &&
            (d->camera_exif_strip_count ||
             d->camera_exif_tile_count)) {
            uint32_t total = 0, i;
            int scan;
            for (i = 0; i < d->camera_exif_strip_count; i++)
                total += d->camera_exif_strip_len[i];
            for (i = 0; i < d->camera_exif_tile_count; i++)
                total += d->camera_exif_tile_len[i];
            scan = uk_dv_jpeg_scan_len(out, r);
            if (scan < 0 || total != (uint32_t)scan) {
                d->camera_exif_ext37_rejected++;
                return -UK_DV_EINVAL;
            }
        }
        /* DEVICE-HAL phase43: 条带/瓷砖内容编码后逐字节对拍
         * 熵扫描数据 (条带按序拼接后接瓷砖按序拼接),
         * 违例不计数响亮拒 (out 内容不作数) */
        if (d->camera_exif_ext38_set &&
            d->camera_exif_strict_strip_tile_content_match) {
            uint32_t total = 0, i, at = 0;
            int scan, off = 0, bad = 0;
            for (i = 0; i < d->camera_exif_strip_count; i++)
                total += d->camera_exif_strip_len[i];
            for (i = 0; i < d->camera_exif_tile_count; i++)
                total += d->camera_exif_tile_len[i];
            scan = uk_dv_jpeg_scan_span(out, r, &off);
            if (scan < 0 || total != (uint32_t)scan) bad = 1;
            for (i = 0; !bad && i < d->camera_exif_strip_count;
                 i++) {
                if (memcmp(out + off + at,
                           d->camera_exif_strip_data[i],
                           d->camera_exif_strip_len[i])) bad = 1;
                at += d->camera_exif_strip_len[i];
            }
            for (i = 0; !bad && i < d->camera_exif_tile_count;
                 i++) {
                if (memcmp(out + off + at,
                           d->camera_exif_tile_data[i],
                           d->camera_exif_tile_len[i])) bad = 1;
                at += d->camera_exif_tile_len[i];
            }
            if (bad) {
                d->camera_exif_ext38_rejected++;
                return -UK_DV_EINVAL;
            }
        }
        /* DEVICE-HAL phase44: 大条带/瓷砖内容编码后逐字节
         * 对拍熵扫描数据 (条带按序拼接后接瓷砖按序拼接,
         * 总数上限 2048B), 违例不计数响亮拒 */
        if (d->camera_exif_ext39_set &&
            d->camera_exif_strict_large_content_match) {
            uint32_t total = 0, i, at = 0;
            int scan, off = 0, bad = 0;
            for (i = 0; i < d->camera_exif_big_strip_count; i++)
                total += d->camera_exif_big_strip_len[i];
            for (i = 0; i < d->camera_exif_big_tile_count; i++)
                total += d->camera_exif_big_tile_len[i];
            scan = uk_dv_jpeg_scan_span(out, r, &off);
            if (scan < 0 || total != (uint32_t)scan) bad = 1;
            for (i = 0; !bad && i < d->camera_exif_big_strip_count;
                 i++) {
                if (memcmp(out + off + at,
                           d->camera_exif_big_strip_data[i],
                           d->camera_exif_big_strip_len[i])) bad = 1;
                at += d->camera_exif_big_strip_len[i];
            }
            for (i = 0; !bad && i < d->camera_exif_big_tile_count;
                 i++) {
                if (memcmp(out + off + at,
                           d->camera_exif_big_tile_data[i],
                           d->camera_exif_big_tile_len[i])) bad = 1;
                at += d->camera_exif_big_tile_len[i];
            }
            if (bad) {
                d->camera_exif_ext39_rejected++;
                return -UK_DV_EINVAL;
            }
        }
        /* DEVICE-HAL phase45: 瓷砖独占/条带瓷砖混合内容
         * 编码后逐字节对拍熵扫描数据 (瓷砖独占只拼瓷砖,
         * 混合条带按序后接瓷砖按序), 违例不计数响亮拒 */
        if (d->camera_exif_ext40_set &&
            (d->camera_exif_strict_ext39_tile_content_match ||
             d->camera_exif_strict_ext39_mixed_content_match)) {
            uint32_t total = 0, i, at = 0;
            int scan, off = 0, bad = 0;
            if (d->camera_exif_strict_ext39_mixed_content_match)
                for (i = 0; i < d->camera_exif_big_strip_count;
                     i++)
                    total += d->camera_exif_big_strip_len[i];
            for (i = 0; i < d->camera_exif_big_tile_count; i++)
                total += d->camera_exif_big_tile_len[i];
            scan = uk_dv_jpeg_scan_span(out, r, &off);
            if (scan < 0 || total != (uint32_t)scan) bad = 1;
            if (d->camera_exif_strict_ext39_mixed_content_match)
                for (i = 0; !bad &&
                     i < d->camera_exif_big_strip_count; i++) {
                    if (memcmp(out + off + at,
                               d->camera_exif_big_strip_data[i],
                               d->camera_exif_big_strip_len[i]))
                        bad = 1;
                    at += d->camera_exif_big_strip_len[i];
                }
            for (i = 0; !bad && i < d->camera_exif_big_tile_count;
                 i++) {
                if (memcmp(out + off + at,
                           d->camera_exif_big_tile_data[i],
                           d->camera_exif_big_tile_len[i]))
                    bad = 1;
                at += d->camera_exif_big_tile_len[i];
            }
            if (bad) {
                d->camera_exif_ext40_rejected++;
                return -UK_DV_EINVAL;
            }
        }
        /* DEVICE-HAL phase46: 条带独占内容编码后逐字节对拍
         * 熵扫描数据 (条带按序拼接), 违例不计数响亮拒 */
        if (d->camera_exif_ext41_set &&
            d->camera_exif_strict_ext39_strip_content_match) {
            uint32_t total = 0, i, at = 0;
            int scan, off = 0, bad = 0;
            for (i = 0; i < d->camera_exif_big_strip_count; i++)
                total += d->camera_exif_big_strip_len[i];
            scan = uk_dv_jpeg_scan_span(out, r, &off);
            if (scan < 0 || total != (uint32_t)scan) bad = 1;
            for (i = 0; !bad && i < d->camera_exif_big_strip_count;
                 i++) {
                if (memcmp(out + off + at,
                           d->camera_exif_big_strip_data[i],
                           d->camera_exif_big_strip_len[i]))
                    bad = 1;
                at += d->camera_exif_big_strip_len[i];
            }
            if (bad) {
                d->camera_exif_ext41_rejected++;
                return -UK_DV_EINVAL;
            }
        }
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
    if (e == 0 && d->camera_exif_ext20_set)
        d->camera_exif_ext20_frames++; /* DEVICE-HAL phase25 */
    if (e == 0 && d->camera_exif_ext21_set)
        d->camera_exif_ext21_frames++; /* DEVICE-HAL phase26 */
    if (e == 0 && d->camera_exif_ext22_set)
        d->camera_exif_ext22_frames++; /* DEVICE-HAL phase27 */
    if (e == 0 && d->camera_exif_ext23_set)
        d->camera_exif_ext23_frames++; /* DEVICE-HAL phase28 */
    if (e == 0 && d->camera_exif_ext24_set)
        d->camera_exif_ext24_frames++; /* DEVICE-HAL phase29 */
    if (e == 0 && d->camera_exif_ext25_set)
        d->camera_exif_ext25_frames++; /* DEVICE-HAL phase30 */
    if (e == 0 && d->camera_exif_ext26_set)
        d->camera_exif_ext26_frames++; /* DEVICE-HAL phase31 */
    if (e == 0 && d->camera_exif_ext27_set)
        d->camera_exif_ext27_frames++; /* DEVICE-HAL phase32 */
    if (e == 0 && d->camera_exif_ext28_set)
        d->camera_exif_ext28_frames++; /* DEVICE-HAL phase33 */
    if (e == 0 && d->camera_exif_ext29_set)
        d->camera_exif_ext29_frames++; /* DEVICE-HAL phase34 */
    if (e == 0 && d->camera_exif_ext30_set)
        d->camera_exif_ext30_frames++; /* DEVICE-HAL phase35 */
    if (e == 0 && d->camera_exif_ext31_set)
        d->camera_exif_ext31_frames++; /* DEVICE-HAL phase36 */
    if (e == 0 && d->camera_exif_ext32_set)
        d->camera_exif_ext32_frames++; /* DEVICE-HAL phase37 */
    if (e == 0 && d->camera_exif_ext33_set)
        d->camera_exif_ext33_frames++; /* DEVICE-HAL phase38 */
    if (e == 0 && d->camera_exif_ext34_set)
        d->camera_exif_ext34_frames++; /* DEVICE-HAL phase39 */
    if (e == 0 && d->camera_exif_ext35_set)
        d->camera_exif_ext35_frames++; /* DEVICE-HAL phase40 */
    if (e == 0 && d->camera_exif_ext36_set)
        d->camera_exif_ext36_frames++; /* DEVICE-HAL phase41 */
    if (e == 0 && d->camera_exif_ext37_set)
        d->camera_exif_ext37_frames++; /* DEVICE-HAL phase42 */
    if (e == 0 && d->camera_exif_ext38_set)
        d->camera_exif_ext38_frames++; /* DEVICE-HAL phase43 */
    if (e == 0 && d->camera_exif_ext39_set)
        d->camera_exif_ext39_frames++; /* DEVICE-HAL phase44 */
    if (e == 0 && d->camera_exif_ext40_set)
        d->camera_exif_ext40_frames++; /* DEVICE-HAL phase45 */
    if (e == 0 && d->camera_exif_ext41_set)
        d->camera_exif_ext41_frames++; /* DEVICE-HAL phase46 */
    if (e == 0 && d->camera_exif_ext42_set)
        d->camera_exif_ext42_frames++; /* DEVICE-HAL phase47 */
    if (e == 0 && d->camera_exif_ext43_set)
        d->camera_exif_ext43_frames++; /* DEVICE-HAL phase48 */
    if (e == 0 && d->camera_exif_ext44_set)
        d->camera_exif_ext44_frames++; /* DEVICE-HAL phase49 */
    if (e == 0 && d->camera_exif_ext45_set)
        d->camera_exif_ext45_frames++; /* DEVICE-HAL phase50 */
    if (e == 0 && d->camera_exif_ext46_set)
        d->camera_exif_ext46_frames++; /* DEVICE-HAL phase51 */
    if (e == 0 && d->camera_exif_ext47_set)
        d->camera_exif_ext47_frames++; /* DEVICE-HAL phase52 */
    if (e == 0 && d->camera_exif_ext48_set)
        d->camera_exif_ext48_frames++; /* DEVICE-HAL phase53 */
    if (e == 0 && d->camera_exif_ext49_set)
        d->camera_exif_ext49_frames++; /* DEVICE-HAL phase54 */
    if (e == 0 && d->camera_exif_ext50_set)
        d->camera_exif_ext50_frames++; /* DEVICE-HAL phase55 */
    if (e == 0 && d->camera_exif_ext51_set)
        d->camera_exif_ext51_frames++; /* DEVICE-HAL phase56 */
    if (e == 0 && d->camera_exif_ext52_set)
        d->camera_exif_ext52_frames++; /* DEVICE-HAL phase57 */
    if (e == 0 && d->camera_exif_ext53_set)
        d->camera_exif_ext53_frames++; /* DEVICE-HAL phase58 */
    if (e == 0 && d->camera_exif_ext54_set)
        d->camera_exif_ext54_frames++; /* DEVICE-HAL phase59 */
    if (e == 0 && d->camera_exif_ext55_set)
        d->camera_exif_ext55_frames++; /* DEVICE-HAL phase60 */
    if (e == 0 && d->camera_exif_ext56_set)
        d->camera_exif_ext56_frames++; /* DEVICE-HAL phase61 */
    if (e == 0 && d->camera_exif_ext57_set)
        d->camera_exif_ext57_frames++; /* DEVICE-HAL phase62 */
    if (e == 0 && d->camera_exif_ext58_set)
        d->camera_exif_ext58_frames++; /* DEVICE-HAL phase63 */
    if (e == 0 && d->camera_exif_ext59_set)
        d->camera_exif_ext59_frames++; /* DEVICE-HAL phase64 */
    if (e == 0 && d->camera_exif_ext60_set)
        d->camera_exif_ext60_frames++; /* DEVICE-HAL phase65 */
    if (e == 0 && d->camera_exif_ext61_set)
        d->camera_exif_ext61_frames++; /* DEVICE-HAL phase66 */
    if (e == 0 && d->camera_exif_ext62_set)
        d->camera_exif_ext62_frames++; /* DEVICE-HAL phase67 */
    if (e == 0 && d->camera_exif_ext63_set)
        d->camera_exif_ext63_frames++; /* DEVICE-HAL phase68 */
    if (e == 0 && d->camera_exif_ext64_set)
        d->camera_exif_ext64_frames++; /* DEVICE-HAL phase69 */
    if (e == 0 && d->camera_exif_ext65_set)
        d->camera_exif_ext65_frames++; /* DEVICE-HAL phase70 */
    if (e == 0 && d->camera_exif_ext66_set)
        d->camera_exif_ext66_frames++; /* DEVICE-HAL phase71 */
    if (e == 0 && d->camera_exif_ext67_set)
        d->camera_exif_ext67_frames++; /* DEVICE-HAL phase72 */
    if (e == 0 && d->camera_exif_ext68_set)
        d->camera_exif_ext68_frames++; /* DEVICE-HAL phase73 */
    if (e == 0 && d->camera_exif_ext69_set)
        d->camera_exif_ext69_frames++; /* DEVICE-HAL phase74 */
    if (e == 0 && d->camera_exif_ext70_set)
        d->camera_exif_ext70_frames++; /* DEVICE-HAL phase75 */
    if (e == 0 && d->camera_exif_ext71_set)
        d->camera_exif_ext71_frames++; /* DEVICE-HAL phase76 */
    if (e == 0 && d->camera_exif_ext72_set)
        d->camera_exif_ext72_frames++; /* DEVICE-HAL phase77 */
    if (e == 0 && d->camera_exif_ext73_set)
        d->camera_exif_ext73_frames++; /* DEVICE-HAL phase78 */
    if (e == 0 && d->camera_exif_ext74_set)
        d->camera_exif_ext74_frames++; /* DEVICE-HAL phase79 */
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
        uk_dv_camera_exif_ext8 ex; char uc[64], hex[193];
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
    case UK_DV_OP_CAMERA_EXIF_EXT20: { /* DEVICE-HAL phase25 */
        uk_dv_camera_exif_ext20 ex;
        char cfa[32], tz[32]; size_t co = 0, to = 0; uint32_t i;
        r = uk_dv_camera_get_exif_ext20(d, arg, &ex);
        if (r < 0) return r;
        cfa[0] = 0; tz[0] = 0;
        for (i = 0; i < ex.cfa_plane_count; i++)
            co += (size_t)snprintf(cfa + co, sizeof(cfa) - co,
                                   "%s%u", i ? "," : "",
                                   ex.cfa_plane_color[i]);
        for (i = 0; i < ex.timezone_count; i++)
            to += (size_t)snprintf(tz + to, sizeof(tz) - to,
                                   "%s%d", i ? "," : "",
                                   ex.timezone_offset[i]);
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext20_set=%d "
            "bad_fax_lines=%d clean_fax_data=%d "
            "consecutive_bad_fax_lines=%d "
            "cfa_plane_color=%s interlace=%d "
            "timezone_offset=%s self_timer_mode=%d "
            "noise_len=%u "
            "exif_ext20_frames=%llu is_real=%d "
            "real_device_verified=0",
            arg, ex.set, ex.bad_fax_lines, ex.clean_fax_data,
            ex.consecutive_bad_fax_lines,
            cfa[0] ? cfa : "none", ex.interlace,
            tz[0] ? tz : "none", ex.self_timer_mode,
            ex.noise_len,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT21: { /* DEVICE-HAL phase26 */
        uk_dv_camera_exif_ext21 ex;
        r = uk_dv_camera_get_exif_ext21(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext21_set=%d "
            "strict_sample_counts=%d strict_cfa_counts=%d "
            "strict_frame_form=%d "
            "exif_ext21_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_sample_counts,
            ex.strict_cfa_counts, ex.strict_frame_form,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT22: { /* DEVICE-HAL phase27 */
        uk_dv_camera_exif_ext22 ex;
        r = uk_dv_camera_get_exif_ext22(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext22_set=%d "
            "strict_photometric_samples=%d "
            "strict_bits_broadcast=%d "
            "strict_color_space_tags=%d "
            "exif_ext22_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_photometric_samples,
            ex.strict_bits_broadcast,
            ex.strict_color_space_tags,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT23: { /* DEVICE-HAL phase28 */
        uk_dv_camera_exif_ext23 ex;
        r = uk_dv_camera_get_exif_ext23(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext23_set=%d "
            "strict_palette_colormap=%d "
            "strict_planar_layout=%d "
            "strict_bits_value_domain=%d "
            "exif_ext23_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_palette_colormap,
            ex.strict_planar_layout,
            ex.strict_bits_value_domain,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT24: { /* DEVICE-HAL phase29 */
        uk_dv_camera_exif_ext24 ex;
        r = uk_dv_camera_get_exif_ext24(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext24_set=%d "
            "strict_complex_domain=%d "
            "strict_undefined_format=%d "
            "strict_domain_consistency=%d "
            "exif_ext24_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_complex_domain,
            ex.strict_undefined_format,
            ex.strict_domain_consistency,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT25: { /* DEVICE-HAL phase30 */
        uk_dv_camera_exif_ext25 ex;
        r = uk_dv_camera_get_exif_ext25(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext25_set=%d "
            "strict_gray_response=%d "
            "strict_transfer_function=%d "
            "strict_undefined_curves=%d "
            "exif_ext25_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_gray_response,
            ex.strict_transfer_function,
            ex.strict_undefined_curves,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT26: { /* DEVICE-HAL phase31 */
        uk_dv_camera_exif_ext26 ex;
        r = uk_dv_camera_get_exif_ext26(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext26_set=%d "
            "strict_transfer_range_values=%d "
            "strict_gray_curve_endpoints=%d "
            "strict_transfer_endpoints=%d "
            "exif_ext26_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_transfer_range_values,
            ex.strict_gray_curve_endpoints,
            ex.strict_transfer_endpoints,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT27: { /* DEVICE-HAL phase32 */
        uk_dv_camera_exif_ext27 ex;
        r = uk_dv_camera_get_exif_ext27(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext27_set=%d "
            "strict_per_channel_bits=%d "
            "strict_gray_density_values=%d "
            "strict_usercomment_codepoints=%d "
            "exif_ext27_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_per_channel_bits,
            ex.strict_gray_density_values,
            ex.strict_usercomment_codepoints,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT28: { /* DEVICE-HAL phase33 */
        uk_dv_camera_exif_ext28 ex;
        r = uk_dv_camera_get_exif_ext28(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext28_set=%d "
            "strict_alpha_channel_bits=%d "
            "strict_xmlpacket_semantics=%d "
            "strict_icc_header_semantics=%d "
            "exif_ext28_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_alpha_channel_bits,
            ex.strict_xmlpacket_semantics,
            ex.strict_icc_header_semantics,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT29: { /* DEVICE-HAL phase34 */
        uk_dv_camera_exif_ext29 ex;
        r = uk_dv_camera_get_exif_ext29(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext29_set=%d "
            "strict_makernote_structure=%d "
            "strict_xmp_attributes=%d "
            "strict_icc_header_extended=%d "
            "exif_ext29_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_makernote_structure,
            ex.strict_xmp_attributes,
            ex.strict_icc_header_extended,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT30: { /* DEVICE-HAL phase35 */
        uk_dv_camera_exif_ext30 ex;
        r = uk_dv_camera_get_exif_ext30(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext30_set=%d "
            "strict_source_exposure_times=%d "
            "strict_xmp_attr_values=%d "
            "strict_icc_datetime=%d "
            "exif_ext30_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_source_exposure_times,
            ex.strict_xmp_attr_values,
            ex.strict_icc_datetime,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT31: { /* DEVICE-HAL phase36 */
        uk_dv_camera_exif_ext31 ex;
        r = uk_dv_camera_get_exif_ext31(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext31_set=%d "
            "strict_xmp_element_content=%d "
            "strict_makernote_entries=%d "
            "strict_strip_tile_frame_geometry=%d "
            "exif_ext31_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_xmp_element_content,
            ex.strict_makernote_entries,
            ex.strict_strip_tile_frame_geometry,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT32: { /* DEVICE-HAL phase37 */
        uk_dv_camera_exif_ext32 ex;
        r = uk_dv_camera_get_exif_ext32(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext32_set=%d "
            "strict_xmp_namespace_dupattr=%d "
            "strict_icc_tag_table=%d "
            "strict_strip_tile_exact_coverage=%d "
            "exif_ext32_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_xmp_namespace_dupattr,
            ex.strict_icc_tag_table,
            ex.strict_strip_tile_exact_coverage,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT33: { /* DEVICE-HAL phase38 */
        uk_dv_camera_exif_ext33 ex;
        r = uk_dv_camera_get_exif_ext33(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext33_set=%d "
            "strict_icc_tag_semantics=%d "
            "strict_transfer_channel_match=%d "
            "strict_makernote_vendor_header=%d "
            "exif_ext33_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_icc_tag_semantics,
            ex.strict_transfer_channel_match,
            ex.strict_makernote_vendor_header,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT34: { /* DEVICE-HAL phase39 */
        uk_dv_camera_exif_ext34 ex;
        r = uk_dv_camera_get_exif_ext34(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext34_set=%d "
            "strict_makernote_vendor_entries=%d "
            "strict_icc_mluc_records=%d "
            "strict_jpeg_proc_linkage=%d "
            "exif_ext34_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_makernote_vendor_entries,
            ex.strict_icc_mluc_records,
            ex.strict_jpeg_proc_linkage,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT35: { /* DEVICE-HAL phase40 */
        uk_dv_camera_exif_ext35 ex;
        r = uk_dv_camera_get_exif_ext35(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext35_set=%d "
            "strip_count=%u tile_count=%u "
            "jpeg_tables_len=%u jpeg_q_len=%u "
            "jpeg_dc_len=%u jpeg_ac_len=%u "
            "exif_ext35_frames=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strip_count, ex.tile_count,
            ex.jpeg_tables_len, ex.jpeg_q_len,
            ex.jpeg_dc_len, ex.jpeg_ac_len,
            (unsigned long long)ex.exif_frames,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT36: { /* DEVICE-HAL phase41 */
        uk_dv_camera_exif_ext36 ex;
        r = uk_dv_camera_get_exif_ext36(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext36_set=%d "
            "strict_strip_tile_data_geometry=%d "
            "strict_jpeg_table_structure=%d "
            "strict_jpeg_table_proc_linkage=%d "
            "exif_ext36_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_strip_tile_data_geometry,
            ex.strict_jpeg_table_structure,
            ex.strict_jpeg_table_proc_linkage,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT37: { /* DEVICE-HAL phase42 */
        uk_dv_camera_exif_ext37 ex;
        r = uk_dv_camera_get_exif_ext37(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext37_set=%d "
            "strict_jpeg_table_encoder_match=%d "
            "strict_jpeg_table_presence_complete=%d "
            "strict_strip_tile_byte_total_match=%d "
            "exif_ext37_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_jpeg_table_encoder_match,
            ex.strict_jpeg_table_presence_complete,
            ex.strict_strip_tile_byte_total_match,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT38: { /* DEVICE-HAL phase43 */
        uk_dv_camera_exif_ext38 ex;
        r = uk_dv_camera_get_exif_ext38(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext38_set=%d "
            "strict_strip_tile_content_match=%d "
            "strict_jpeg_ac_full_table_stream=%d "
            "strict_jpeg_stream_huffman_pair_complete=%d "
            "exif_ext38_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_strip_tile_content_match,
            ex.strict_jpeg_ac_full_table_stream,
            ex.strict_jpeg_stream_huffman_pair_complete,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT39: { /* DEVICE-HAL phase44 */
        uk_dv_camera_exif_ext39 ex;
        r = uk_dv_camera_get_exif_ext39(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext39_set=%d "
            "strip_count=%u tile_count=%u "
            "jpeg_tables_len=%u jpeg_q_len=%u "
            "jpeg_dc_len=%u jpeg_ac_len=%u "
            "strict_six_segment_stream_complete=%d "
            "strict_ac_full_table_direct=%d "
            "strict_large_content_match=%d "
            "exif_ext39_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strip_count, ex.tile_count,
            ex.jpeg_tables_len, ex.jpeg_q_len,
            ex.jpeg_dc_len, ex.jpeg_ac_len,
            ex.strict_six_segment_stream_complete,
            ex.strict_ac_full_table_direct,
            ex.strict_large_content_match,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT40: { /* DEVICE-HAL phase45 */
        uk_dv_camera_exif_ext40 ex;
        r = uk_dv_camera_get_exif_ext40(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext40_set=%d "
            "strict_jis_x0212_present=%d "
            "strict_ext39_tile_content_match=%d "
            "strict_ext39_mixed_content_match=%d "
            "exif_ext40_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set, ex.strict_jis_x0212_present,
            ex.strict_ext39_tile_content_match,
            ex.strict_ext39_mixed_content_match,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT41: { /* DEVICE-HAL phase46 */
        uk_dv_camera_exif_ext41 ex;
        r = uk_dv_camera_get_exif_ext41(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext41_set=%d "
            "strict_jis_halfwidth_katakana_present=%d "
            "strict_jis_x0212_halfwidth_coexist=%d "
            "strict_ext39_strip_content_match=%d "
            "exif_ext41_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_jis_halfwidth_katakana_present,
            ex.strict_jis_x0212_halfwidth_coexist,
            ex.strict_ext39_strip_content_match,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT42: { /* DEVICE-HAL phase47 */
        uk_dv_camera_exif_ext42 ex;
        r = uk_dv_camera_get_exif_ext42(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext42_set=%d "
            "strict_jis_roman_present=%d "
            "strict_jis_roman_yen_overline=%d "
            "strict_jis_x0212_allocated_rows=%d "
            "exif_ext42_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_jis_roman_present,
            ex.strict_jis_roman_yen_overline,
            ex.strict_jis_x0212_allocated_rows,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT43: { /* DEVICE-HAL phase48 */
        uk_dv_camera_exif_ext43 ex;
        r = uk_dv_camera_get_exif_ext43(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext43_set=%d "
            "strict_jis_roman_halfwidth_coexist=%d "
            "strict_jis_x0212_allocated_points=%d "
            "strict_icc_header_tail=%d "
            "exif_ext43_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_jis_roman_halfwidth_coexist,
            ex.strict_jis_x0212_allocated_points,
            ex.strict_icc_header_tail,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT44: { /* DEVICE-HAL phase49 */
        uk_dv_camera_exif_ext44 ex;
        r = uk_dv_camera_get_exif_ext44(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext44_set=%d "
            "strict_makernote_private_semantics=%d "
            "strict_icc_chad_a2b_b2a=%d "
            "strict_jis_four_state_coexist=%d "
            "exif_ext44_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_private_semantics,
            ex.strict_icc_chad_a2b_b2a,
            ex.strict_jis_four_state_coexist,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT45: { /* DEVICE-HAL phase50 */
        uk_dv_camera_exif_ext45 ex;
        r = uk_dv_camera_get_exif_ext45(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext45_set=%d "
            "strict_makernote_undefined_composite=%d "
            "strict_icc_mab_clut_matrix=%d "
            "strict_jis_four_state_order_repeat=%d "
            "exif_ext45_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_undefined_composite,
            ex.strict_icc_mab_clut_matrix,
            ex.strict_jis_four_state_order_repeat,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT46: { /* DEVICE-HAL phase51 */
        uk_dv_camera_exif_ext46 ex;
        r = uk_dv_camera_get_exif_ext46(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext46_set=%d "
            "strict_makernote_composite_enum_ranges=%d "
            "strict_icc_mab_curve_clut_corners=%d "
            "strict_jis_segment_limits_ascii_mix=%d "
            "exif_ext46_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_composite_enum_ranges,
            ex.strict_icc_mab_curve_clut_corners,
            ex.strict_jis_segment_limits_ascii_mix,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT47: { /* DEVICE-HAL phase52 */
        uk_dv_camera_exif_ext47 ex;
        r = uk_dv_camera_get_exif_ext47(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext47_set=%d "
            "strict_makernote_canon_named_enum=%d "
            "strict_icc_curve_samples_clut_edges=%d "
            "strict_jis_ascii_roman_yen_overline_mix=%d "
            "exif_ext47_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_named_enum,
            ex.strict_icc_curve_samples_clut_edges,
            ex.strict_jis_ascii_roman_yen_overline_mix,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT48: { /* DEVICE-HAL phase53 */
        uk_dv_camera_exif_ext48 ex;
        r = uk_dv_camera_get_exif_ext48(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext48_set=%d "
            "strict_makernote_canon_shot_af_named_enum=%d "
            "strict_icc_matrix_curve_clut_interior=%d "
            "strict_jis_roman_full_byte_domain=%d "
            "exif_ext48_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_shot_af_named_enum,
            ex.strict_icc_matrix_curve_clut_interior,
            ex.strict_jis_roman_full_byte_domain,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT49: { /* DEVICE-HAL phase54 */
        uk_dv_camera_exif_ext49 ex;
        r = uk_dv_camera_get_exif_ext49(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext49_set=%d "
            "strict_makernote_canon_shot_af_coexist_named=%d "
            "strict_icc_full_chain_composite=%d "
            "strict_jis_roman_byte_coverage=%d "
            "exif_ext49_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_shot_af_coexist_named,
            ex.strict_icc_full_chain_composite,
            ex.strict_jis_roman_byte_coverage,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT50: { /* DEVICE-HAL phase55 */
        uk_dv_camera_exif_ext50 ex;
        r = uk_dv_camera_get_exif_ext50(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext50_set=%d "
            "strict_makernote_sony_nikon_named_enum=%d "
            "strict_icc_full_chain_pointwise=%d "
            "strict_jis_roman_class_coverage=%d "
            "exif_ext50_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_sony_nikon_named_enum,
            ex.strict_icc_full_chain_pointwise,
            ex.strict_jis_roman_class_coverage,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT51: { /* DEVICE-HAL phase56 */
        uk_dv_camera_exif_ext51 ex;
        r = uk_dv_camera_get_exif_ext51(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext51_set=%d "
            "strict_makernote_other_named_enum=%d "
            "strict_icc_full_chain_channel_points=%d "
            "strict_jis_roman_class_coverage4=%d "
            "exif_ext51_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_enum,
            ex.strict_icc_full_chain_channel_points,
            ex.strict_jis_roman_class_coverage4,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT52: { /* DEVICE-HAL phase57 */
        uk_dv_camera_exif_ext52 ex;
        r = uk_dv_camera_get_exif_ext52(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext52_set=%d "
            "strict_makernote_other_named_unique=%d "
            "strict_icc_full_chain_endpoint_points=%d "
            "strict_jis_halfwidth_class_account=%d "
            "exif_ext52_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_unique,
            ex.strict_icc_full_chain_endpoint_points,
            ex.strict_jis_halfwidth_class_account,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT53: { /* DEVICE-HAL phase58 */
        uk_dv_camera_exif_ext53 ex;
        r = uk_dv_camera_get_exif_ext53(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext53_set=%d "
            "strict_makernote_other_named_tag_order=%d "
            "strict_icc_four_channel_points=%d "
            "strict_jis_halfwidth_class_account2=%d "
            "exif_ext53_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_tag_order,
            ex.strict_icc_four_channel_points,
            ex.strict_jis_halfwidth_class_account2,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT54: { /* DEVICE-HAL phase59 */
        uk_dv_camera_exif_ext54 ex;
        r = uk_dv_camera_get_exif_ext54(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext54_set=%d "
            "strict_makernote_other_named_value_order=%d "
            "strict_icc_four_channel_output_points=%d "
            "strict_jis_halfwidth_class_account3=%d "
            "exif_ext54_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_value_order,
            ex.strict_icc_four_channel_output_points,
            ex.strict_jis_halfwidth_class_account3,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT55: { /* DEVICE-HAL phase60 */
        uk_dv_camera_exif_ext55 ex;
        r = uk_dv_camera_get_exif_ext55(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext55_set=%d "
            "strict_makernote_other_named_value_strict_order=%d "
            "strict_icc_four_channel_input_points=%d "
            "strict_jis_halfwidth_range_endpoints=%d "
            "exif_ext55_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_value_strict_order,
            ex.strict_icc_four_channel_input_points,
            ex.strict_jis_halfwidth_range_endpoints,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT56: { /* DEVICE-HAL phase61 */
        uk_dv_camera_exif_ext56 ex;
        r = uk_dv_camera_get_exif_ext56(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext56_set=%d "
            "strict_makernote_other_named_value_step=%d "
            "strict_icc_four_channel_m_points=%d "
            "strict_jis_halfwidth_endpoint_order=%d "
            "exif_ext56_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_value_step,
            ex.strict_icc_four_channel_m_points,
            ex.strict_jis_halfwidth_endpoint_order,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT57: { /* DEVICE-HAL phase62 */
        uk_dv_camera_exif_ext57 ex;
        r = uk_dv_camera_get_exif_ext57(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext57_set=%d "
            "strict_makernote_other_named_value_step_bound=%d "
            "strict_icc_four_channel_a_points=%d "
            "strict_jis_halfwidth_endpoint_span=%d "
            "exif_ext57_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_value_step_bound,
            ex.strict_icc_four_channel_a_points,
            ex.strict_jis_halfwidth_endpoint_span,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT58: { /* DEVICE-HAL phase63 */
        uk_dv_camera_exif_ext58 ex;
        r = uk_dv_camera_get_exif_ext58(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext58_set=%d "
            "strict_makernote_other_named_value_step_exact=%d "
            "strict_icc_four_channel_curve_width_linkage=%d "
            "strict_jis_halfwidth_endpoint_span_tight=%d "
            "exif_ext58_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_value_step_exact,
            ex.strict_icc_four_channel_curve_width_linkage,
            ex.strict_jis_halfwidth_endpoint_span_tight,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT59: { /* DEVICE-HAL phase64 */
        uk_dv_camera_exif_ext59 ex;
        r = uk_dv_camera_get_exif_ext59(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext59_set=%d "
            "strict_makernote_other_named_value_step_exact_first_zero=%d "
            "strict_icc_four_channel_curve_width_linkage_eighth=%d "
            "strict_jis_halfwidth_endpoint_span_tighter=%d "
            "exif_ext59_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_value_step_exact_first_zero,
            ex.strict_icc_four_channel_curve_width_linkage_eighth,
            ex.strict_jis_halfwidth_endpoint_span_tighter,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT60: { /* DEVICE-HAL phase65 */
        uk_dv_camera_exif_ext60 ex;
        r = uk_dv_camera_get_exif_ext60(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext60_set=%d "
            "strict_makernote_other_named_value_step_exact_first_zero_last_two_three=%d "
            "strict_icc_four_channel_curve_width_linkage_sixteenth=%d "
            "strict_jis_halfwidth_endpoint_span_tightest=%d "
            "exif_ext60_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_value_step_exact_first_zero_last_two_three,
            ex.strict_icc_four_channel_curve_width_linkage_sixteenth,
            ex.strict_jis_halfwidth_endpoint_span_tightest,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT61: { /* DEVICE-HAL phase66 */
        uk_dv_camera_exif_ext61 ex;
        r = uk_dv_camera_get_exif_ext61(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext61_set=%d "
            "strict_makernote_other_named_value_step_exact_first_zero_last_three=%d "
            "strict_icc_four_channel_curve_width_linkage_thirty_second=%d "
            "strict_jis_halfwidth_endpoint_span_at_most_two=%d "
            "exif_ext61_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_other_named_value_step_exact_first_zero_last_three,
            ex.strict_icc_four_channel_curve_width_linkage_thirty_second,
            ex.strict_jis_halfwidth_endpoint_span_at_most_two,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT62: { /* DEVICE-HAL phase67 */
        uk_dv_camera_exif_ext62 ex;
        r = uk_dv_camera_get_exif_ext62(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext62_set=%d "
            "strict_makernote_canon_three_composite_coexist_named=%d "
            "strict_icc_four_channel_curve_width_linkage_sixty_fourth=%d "
            "strict_jis_halfwidth_endpoint_span_at_most_one=%d "
            "exif_ext62_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_coexist_named,
            ex.strict_icc_four_channel_curve_width_linkage_sixty_fourth,
            ex.strict_jis_halfwidth_endpoint_span_at_most_one,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT63: { /* DEVICE-HAL phase68 */
        uk_dv_camera_exif_ext63 ex;
        r = uk_dv_camera_get_exif_ext63(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext63_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven=%d "
            "strict_icc_four_channel_curve_width_linkage_one_twenty_eighth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair=%d "
            "exif_ext63_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven,
            ex.strict_icc_four_channel_curve_width_linkage_one_twenty_eighth,
            ex.strict_jis_halfwidth_endpoint_leading_pair,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT64: { /* DEVICE-HAL phase69 */
        uk_dv_camera_exif_ext64 ex;
        r = uk_dv_camera_get_exif_ext64(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext64_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct=%d "
            "strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_upper_three=%d "
            "exif_ext64_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_distinct,
            ex.strict_icc_four_channel_curve_width_linkage_two_hundred_fifty_sixth,
            ex.strict_jis_halfwidth_endpoint_leading_pair_upper_three,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT65: { /* DEVICE-HAL phase70 */
        uk_dv_camera_exif_ext65 ex;
        r = uk_dv_camera_get_exif_ext65(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext65_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three=%d "
            "strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three=%d "
            "exif_ext65_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_three,
            ex.strict_icc_four_channel_curve_width_linkage_five_hundred_twelfth,
            ex.strict_jis_halfwidth_endpoint_leading_pair_upper_digit_three,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT66: { /* DEVICE-HAL phase71 */
        uk_dv_camera_exif_ext66 ex;
        r = uk_dv_camera_get_exif_ext66(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext66_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four=%d "
            "strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff=%d "
            "exif_ext66_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_four,
            ex.strict_icc_four_channel_curve_width_linkage_one_thousand_twenty_fourth,
            ex.strict_jis_halfwidth_endpoint_leading_pair_punct_three_tradeoff,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT67: { /* DEVICE-HAL phase72 */
        uk_dv_camera_exif_ext67 ex;
        r = uk_dv_camera_get_exif_ext67(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext67_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five=%d "
            "strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight=%d "
            "exif_ext67_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_five,
            ex.strict_icc_four_channel_curve_width_linkage_two_thousand_forty_eighth,
            ex.strict_jis_halfwidth_endpoint_leading_pair_punct_exact_three_distinct_exact_eight,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT68: { /* DEVICE-HAL phase73 */
        uk_dv_camera_exif_ext68 ex;
        r = uk_dv_camera_get_exif_ext68(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext68_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six=%d "
            "strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two=%d "
            "exif_ext68_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six,
            ex.strict_icc_four_channel_curve_width_linkage_four_thousand_ninety_sixth,
            ex.strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_three_digit_two,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT69: { /* DEVICE-HAL phase74 */
        uk_dv_camera_exif_ext69 ex;
        r = uk_dv_camera_get_exif_ext69(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext69_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct=%d "
            "strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff=%d "
            "exif_ext69_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_pairwise_distinct,
            ex.strict_icc_four_channel_curve_width_linkage_eight_thousand_one_hundred_ninety_second,
            ex.strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_tradeoff,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT70: { /* DEVICE-HAL phase75 */
        uk_dv_camera_exif_ext70 ex;
        r = uk_dv_camera_get_exif_ext70(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext70_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct=%d "
            "strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper=%d "
            "exif_ext70_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_pairwise_distinct,
            ex.strict_icc_four_channel_curve_width_linkage_sixteen_thousand_three_hundred_eighty_fourth,
            ex.strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT71: { /* DEVICE-HAL phase76 */
        uk_dv_camera_exif_ext71 ex;
        r = uk_dv_camera_get_exif_ext71(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext71_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct=%d "
            "strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit=%d "
            "exif_ext71_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_pairwise_distinct,
            ex.strict_icc_four_channel_curve_width_linkage_thirty_two_thousand_seven_hundred_sixty_eighth,
            ex.strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT72: { /* DEVICE-HAL phase77 */
        uk_dv_camera_exif_ext72 ex;
        r = uk_dv_camera_get_exif_ext72(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext72_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct=%d "
            "strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four=%d "
            "exif_ext72_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_pairwise_distinct,
            ex.strict_icc_four_channel_curve_width_linkage_sixty_five_thousand_five_hundred_thirty_sixth,
            ex.strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT73: { /* DEVICE-HAL phase78 */
        uk_dv_camera_exif_ext73 ex;
        r = uk_dv_camera_get_exif_ext73(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext73_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct=%d "
            "strict_icc_four_channel_curve_width_linkage_zero=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two=%d "
            "exif_ext73_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_pairwise_distinct,
            ex.strict_icc_four_channel_curve_width_linkage_zero,
            ex.strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
            uk_dv_effective(d, UK_DV_CAMERA) == 1);
        break; }
    case UK_DV_OP_CAMERA_EXIF_EXT74: { /* DEVICE-HAL phase79 */
        uk_dv_camera_exif_ext74 ex;
        r = uk_dv_camera_get_exif_ext74(d, arg, &ex);
        if (r < 0) return r;
        n = snprintf(tmp, sizeof(tmp),
            "cam_id=%u exif_ext74_set=%d "
            "strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct=%d "
            "strict_icc_four_channel_curve_width_linkage_zero_curv_only=%d "
            "strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three=%d "
            "exif_ext74_frames=%llu rejected_encodes=%llu "
            "is_real=%d real_device_verified=0",
            arg, ex.set,
            ex.strict_makernote_canon_three_composite_word_count_exact_seven_pairwise_hamming_six_word_sum_weighted_sum_squared_sum_cubed_sum_fourth_power_sum_weighted_squared_sum_pairwise_distinct,
            ex.strict_icc_four_channel_curve_width_linkage_zero_curv_only,
            ex.strict_jis_halfwidth_endpoint_leading_pair_class_exact_punct_three_upper_two_digit_three_class_order_punct_digit_upper_class_last_order_punct_upper_digit_class_runs_at_most_four_final_run_at_least_two_first_run_exact_three,
            (unsigned long long)ex.exif_frames,
            (unsigned long long)ex.rejected_encodes,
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
