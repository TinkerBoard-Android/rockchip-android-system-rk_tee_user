// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2024 Rockchip Electronics Co. Ltd.
 */
#include <string.h>
#include <tee_internal_api.h>
#include "rktest_handle.h"
#include "../rk_public_api/rk_crypto_api.h"

typedef struct {
	uint32_t tsp_index;
	uint32_t key_group;
	uint32_t is_odd_cw;
	uint32_t reserved;
} keylad_tsp_cfg;

typedef struct {
	uint32_t algo;
	uint32_t mode;
	uint32_t enc;
	uint32_t len;
	uint8_t buff[32];
	uint8_t iv[16];
} keylad_data_t;

typedef struct {
	keylad_data_t ek3;
	keylad_data_t ek2;
	keylad_data_t ek1;
	keylad_data_t nonce;
} keylad_flow_data;

/* must same with enum RK_CRYPTO_ALGO */
enum RK_KEYLAD_ALGO {
	KL_ALGO_AES = 1,
	KL_ALGO_DES,
	KL_ALGO_TDES,
	KL_ALGO_SM4,
	KL_ALGO_MAX
};

/* must same with enum RK_CIPIHER_MODE  */
enum RK_KEYLAD_MODE {
	KL_MODE_ECB = 0,
	KL_MODE_CBC,
	KL_MODE_CTS,
	KL_MODE_CTR,
	KL_MODE_CFB,
	KL_MODE_OFB,
	KL_MODE_XTS,
	KL_MODE_CCM,
	KL_MODE_GCM,
	KL_MODE_CMAC,
	KL_MODE_CBC_MAC,
	KL_MODE_MAX
};

/* Algorithm operation */
#define RK_MODE_ENCRYPT			1
#define RK_MODE_DECRYPT			0

enum RK_OEM_OTP_KEYID {
	RK_OEM_OTP_KEY0 = 0,
	RK_OEM_OTP_KEY1 = 1,
	RK_OEM_OTP_KEY2 = 2,
	RK_OEM_OTP_KEY3 = 3,
	RK_OEM_OTP_KEYMAX
};

enum RK_ESCK_KEYID {
	RK_ESCK_KEY0 = 0,
	RK_ESCK_KEYMAX
};

#define STORAGE_UUID { 0x2d26d8a8, 0x5134, 0x4dd8, \
		{ 0xb3, 0x2f, 0xb3, 0x4b, 0xce, 0xeb, 0xc4, 0x71 } }
#define STORAGE_CMD_WRITE_OEM_OTP_KEY			14
#define STORAGE_CMD_OEM_OTP_KEY_IS_WRITTEN		16
#define STORAGE_CMD_WRITE_ESCK_KEY			27
#define STORAGE_CMD_ESCK_KEY_IS_WRITTEN			28

#define RK_CRYPTO_SERVICE_UUID	{ 0x0cacdb5d, 0x4fea, 0x466c, \
		{ 0x97, 0x16, 0x3d, 0x54, 0x16, 0x52, 0x83, 0x0f } }
#define CRYPTO_SERVICE_CMD_KEYLAD_FLOW_NORMAL		0x00000004
#define CRYPTO_SERVICE_CMD_KEYLAD_FLOW_DERIVE		0x00000005
#define CRYPTO_SERVICE_CMD_USER_TA_OEM_OTP_KEY_HMAC	0x00000006

static const uint32_t g_test_oem_key_id = RK_OEM_OTP_KEY1;
static const uint32_t g_test_esck_key_id = RK_ESCK_KEY0;

/****************************************************
 * ESCK data for derive test
 ****************************************************/
static const uint8_t esck_data[] = {
	0xa0, 0x29, 0x56, 0x7f, 0x45, 0x29, 0x56, 0x16,
	0x46, 0x29, 0x56, 0x17, 0xa3, 0x29, 0x56, 0x33,
};

/****************************************************
 * OEM key data RK_OEM_OTP_KEY1 for normal test
 ****************************************************/
static const uint8_t otp_key1[] = {
	0xdf, 0x20, 0x5a, 0xb3, 0x88, 0x50, 0x9e, 0x4f,
	0x01, 0x21, 0xe7, 0xc9, 0x24, 0x00, 0x1b, 0x84,
	0x2a, 0xfb, 0x83, 0xac, 0xe4, 0x61, 0x4a, 0x94,
	0x1f, 0xf4, 0x84, 0xc3, 0x1f, 0xe5, 0x52, 0xc7,
};

static const uint8_t ek3_data[] = {
	0xa4, 0xd2, 0xe1, 0x0a, 0x80, 0x17, 0x43, 0x67,
	0x05, 0x08, 0x07, 0x3d, 0xe3, 0x46, 0x13, 0x15,
};

static const uint8_t ek2_data[] = {
	0xef, 0x5e, 0xa3, 0xaf, 0x1d, 0x3b, 0x8d, 0x18,
	0xa2, 0x30, 0x68, 0x66, 0x78, 0x68, 0x59, 0x2a,
};

static const uint8_t ek1_data[] = {
	0xb5, 0x29, 0xc1, 0xef, 0xa3, 0x91, 0xc4, 0x1c,
};

static const uint8_t nonce_data[] = {
	0x60, 0x3b, 0x4f, 0xfc, 0x56, 0x60, 0x88, 0x28,
	0xc1, 0x9a, 0x91, 0xbe, 0xae, 0xf3, 0x37, 0x65,
};

static const uint8_t da_data_normal[] = {
	0x85, 0x37, 0x06, 0x8f, 0x17, 0xd1, 0x4a, 0x31,
	0xd6, 0x91, 0x26, 0xb0, 0x21, 0x9d, 0x28, 0x8d,
};

static const uint8_t da_data_derive[] = {
	0xc1, 0x8c, 0x03, 0xf6, 0x90, 0xab, 0x79, 0x19,
	0x0d, 0xad, 0xc0, 0xcb, 0x27, 0x35, 0x30, 0x6e,
};

static const uint8_t cw_data_normal[] = {
	0x27, 0xe9, 0x0e, 0x0e, 0x2d, 0x0e, 0x59, 0xa1,
};

static const uint8_t cw_data_derive[] = {
	0xdc, 0x47, 0xbe, 0x34, 0x3a, 0x26, 0x79, 0x8e,
};

static const char *kl_algo2name[] = {
	[KL_ALGO_AES]  = "AES",
	[KL_ALGO_DES]  = "DES",
	[KL_ALGO_TDES] = "TDES",
	[KL_ALGO_SM4]  = "SM4",
};

static const char *kl_mode2name[] = {
	[KL_MODE_ECB] = "ECB",
	[KL_MODE_CBC] = "CBC",
	[KL_MODE_CTS] = "CTS",
	[KL_MODE_CTR] = "CTR",
	[KL_MODE_CFB] = "CFB",
	[KL_MODE_OFB] = "OFB",
};

#define GET_ENC_NAME(x) ((x) == RK_MODE_DECRYPT ? "DECRYPT" : "ENCRYPT")

static bool rk_is_oem_otp_key_written(enum RK_OEM_OTP_KEYID key_id)
{
	TEE_UUID sta_uuid = STORAGE_UUID;
	TEE_TASessionHandle sta_session = TEE_HANDLE_NULL;
	uint32_t origin;
	TEE_Result res;
	TEE_Param taParams[4];
	uint32_t nParamTypes;

	if (key_id > RK_OEM_OTP_KEYMAX)
		return TEE_ERROR_BAD_PARAMETERS;

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	res = TEE_OpenTASession(&sta_uuid, 0, nParamTypes, taParams, &sta_session, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_OpenTASession failed\n");
		goto exit;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INOUT,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	taParams[0].value.a = key_id;

	res = TEE_InvokeTACommand(sta_session, 0, STORAGE_CMD_OEM_OTP_KEY_IS_WRITTEN,
				  nParamTypes, taParams, &origin);
	if (res != TEE_SUCCESS)
		EMSG("TEE_InvokeTACommand returned 0x%x\n", res);

	TEE_CloseTASession(sta_session);

	sta_session = TEE_HANDLE_NULL;

exit:
	return res ? false : taParams[0].value.b;
}

static bool rk_is_esck_written(enum RK_ESCK_KEYID key_id)
{
	TEE_UUID sta_uuid = STORAGE_UUID;
	TEE_TASessionHandle sta_session = TEE_HANDLE_NULL;
	uint32_t origin;
	TEE_Result res;
	TEE_Param taParams[4];
	uint32_t nParamTypes;

	if (key_id > RK_ESCK_KEYMAX)
		return TEE_ERROR_BAD_PARAMETERS;

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	res = TEE_OpenTASession(&sta_uuid, 0, nParamTypes, taParams, &sta_session, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_OpenTASession failed\n");
		goto exit;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INOUT,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	taParams[0].value.a = key_id;

	res = TEE_InvokeTACommand(sta_session, 0, STORAGE_CMD_ESCK_KEY_IS_WRITTEN,
				  nParamTypes, taParams, &origin);
	if (res != TEE_SUCCESS)
		EMSG("TEE_InvokeTACommand returned 0x%x\n", res);

	TEE_CloseTASession(sta_session);

	sta_session = TEE_HANDLE_NULL;

exit:
	return res ? false : taParams[0].value.b;
}

static TEE_Result rk_write_oem_otp_key(enum RK_OEM_OTP_KEYID key_id, uint8_t *key, uint32_t key_len)
{
	TEE_UUID sta_uuid = STORAGE_UUID;
	TEE_TASessionHandle sta_session = TEE_HANDLE_NULL;
	uint32_t origin;
	TEE_Result res;
	TEE_Param taParams[4];
	uint32_t nParamTypes;

	if (key_id > RK_OEM_OTP_KEYMAX)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!key || key_len > 32)
		return TEE_ERROR_BAD_PARAMETERS;

	IMSG("Start write OEM KEY%d data to otp...\n", key_id - RK_OEM_OTP_KEY0);
	ta_dump_hex("key value", key, key_len);

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	res = TEE_OpenTASession(&sta_uuid, 0, nParamTypes, taParams, &sta_session, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_OpenTASession failed\n");
		goto exit;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	taParams[0].value.a       = key_id;
	taParams[1].memref.size   = key_len;
	taParams[1].memref.buffer = key;

	res = TEE_InvokeTACommand(sta_session, 0, STORAGE_CMD_WRITE_OEM_OTP_KEY,
				  nParamTypes, taParams, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_InvokeTACommand returned 0x%x\n", res);
	}

	TEE_CloseTASession(sta_session);

	sta_session = TEE_HANDLE_NULL;

exit:
	if (res)
		IMSG("Write OEM KEY%d data to otp failed.\n",key_id - RK_OEM_OTP_KEY0);
	else
		EMSG("Write OEM KEY%d data to otp success.\n", key_id - RK_OEM_OTP_KEY0);

	return res;
}

static TEE_Result rk_write_esck(enum RK_ESCK_KEYID key_id, uint8_t *key, uint32_t key_len)
{
	TEE_UUID sta_uuid = STORAGE_UUID;
	TEE_TASessionHandle sta_session = TEE_HANDLE_NULL;
	uint32_t origin;
	TEE_Result res;
	TEE_Param taParams[4];
	uint32_t nParamTypes;

	if (key_id > RK_ESCK_KEYMAX)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!key || key_len != 16)
		return TEE_ERROR_BAD_PARAMETERS;

	IMSG("Start write ESCK%d data to otp...\n", key_id - RK_ESCK_KEY0);
	ta_dump_hex("key value", key, key_len);

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	res = TEE_OpenTASession(&sta_uuid, 0, nParamTypes, taParams, &sta_session, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_OpenTASession failed\n");
		goto exit;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	taParams[0].value.a       = key_id;
	taParams[1].memref.size   = key_len;
	taParams[1].memref.buffer = key;

	res = TEE_InvokeTACommand(sta_session, 0, STORAGE_CMD_WRITE_ESCK_KEY,
				  nParamTypes, taParams, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_InvokeTACommand returned 0x%x\n", res);
	}

	TEE_CloseTASession(sta_session);

	sta_session = TEE_HANDLE_NULL;

exit:
	if (res)
		IMSG("Write ESCK%d data to otp failed.\n", key_id - RK_ESCK_KEY0);
	else
		EMSG("Write ESCK%d data to otp success.\n", key_id - RK_ESCK_KEY0);

	return res;
}

static void rk_init_flow_test_data(keylad_flow_data *flow_data, keylad_data_t *da, bool is_derive)
{
	const char *flow_name = is_derive ? "DERIVE" : "NORMAL";

	memset(flow_data, 0x00, sizeof(*flow_data));

	flow_data->ek3.algo   = is_derive ? KL_ALGO_TDES : KL_ALGO_AES;
	flow_data->ek3.mode   = KL_MODE_ECB;
	flow_data->ek3.enc    = RK_MODE_DECRYPT;
	flow_data->ek3.len    = sizeof(ek3_data);
	memcpy(flow_data->ek3.buff, ek3_data, sizeof(ek3_data));

	flow_data->ek2.algo   = is_derive ? KL_ALGO_TDES : KL_ALGO_AES;
	flow_data->ek2.mode   = KL_MODE_ECB;
	flow_data->ek2.enc    = RK_MODE_DECRYPT;
	flow_data->ek2.len    = sizeof(ek2_data);
	memcpy(flow_data->ek2.buff, ek2_data, sizeof(ek2_data));

	/* cw is only 8byte, must use TDES */
	flow_data->ek1.algo   = KL_ALGO_TDES;
	flow_data->ek1.mode   = KL_MODE_ECB;
	flow_data->ek1.enc    = RK_MODE_DECRYPT;
	flow_data->ek1.len    = sizeof(ek1_data);
	memcpy(flow_data->ek1.buff, ek1_data, sizeof(ek1_data));

	flow_data->nonce.algo = is_derive ? KL_ALGO_TDES : KL_ALGO_AES;
	flow_data->nonce.mode = KL_MODE_ECB;
	flow_data->nonce.enc  = RK_MODE_DECRYPT;
	flow_data->nonce.len  = sizeof(nonce_data);
	memcpy(flow_data->nonce.buff, nonce_data, sizeof(nonce_data));

	memset(da, 0x00, sizeof(*da));
	da->algo = is_derive ? KL_ALGO_TDES : KL_ALGO_AES;;
	da->mode = KL_MODE_ECB;
	da->enc  = RK_MODE_DECRYPT;
	da->len  = sizeof(da_data_normal);

	IMSG("========================= %s CW param =========================\n", flow_name);
	IMSG("Ek3(K2)    using \t%4s %s %3ubits %s\n",
	     kl_algo2name[flow_data->ek3.algo],
	     kl_mode2name[flow_data->ek3.mode],
	     flow_data->ek3.len * 8,
	     GET_ENC_NAME(flow_data->ek3.enc));
	IMSG("Ek2(K1)    using \t%4s %s %3ubits %s\n",
	     kl_algo2name[flow_data->ek2.algo],
	     kl_mode2name[flow_data->ek2.mode],
	     flow_data->ek2.len * 8,
	     GET_ENC_NAME(flow_data->ek2.enc));
	IMSG("Ek1(CW)    using \t%4s %s %3ubits %s\n",
	     kl_algo2name[flow_data->ek1.algo],
	     kl_mode2name[flow_data->ek1.mode],
	     flow_data->ek1.len * 8,
	     GET_ENC_NAME(flow_data->ek1.enc));

	IMSG("========================= %s DA param =========================\n", flow_name);
	IMSG("Ek2(K2)    using \t%4s %s %3ubits %s\n",
	     kl_algo2name[flow_data->ek2.algo],
	     kl_mode2name[flow_data->ek2.mode],
	     flow_data->ek2.len * 8,
	     GET_ENC_NAME(flow_data->ek2.enc));
	IMSG("Dk2(Nonce) using \t%4s %s %3ubits %s\n",
	     kl_algo2name[da->algo],
	     kl_mode2name[da->mode],
	     da->len * 8,
	     GET_ENC_NAME(da->enc));

	if (is_derive)
		ta_dump_hex("DERIVE_CW", cw_data_derive, sizeof(cw_data_derive));
	else
		ta_dump_hex("NORMAL_CW", cw_data_normal, sizeof(cw_data_normal));

	IMSG("============================================================\n");
}

static TEE_Result rk_keylad_flow_normal_test(void)
{
	TEE_UUID sta_uuid = RK_CRYPTO_SERVICE_UUID;
	TEE_TASessionHandle sta_session = TEE_HANDLE_NULL;
	uint32_t origin;
	TEE_Result res;
	TEE_Param taParams[4];
	uint32_t nParamTypes;
	uint32_t otp_key_id = 0;
	keylad_tsp_cfg tsp_cfg;
	keylad_data_t da;
	keylad_flow_data flow_data;

	IMSG("---------------------------- %s start --------------------------\n", __func__);
	if (!rk_is_oem_otp_key_written(g_test_oem_key_id)) {
		IMSG("Please write OEM KEY%u first [ rktest keylad_write ] !!!!!!!!!!!\n",
		     g_test_oem_key_id);
		res = TEE_ERROR_BAD_STATE;
		goto exit;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	res = TEE_OpenTASession(&sta_uuid, 0, nParamTypes, taParams, &sta_session, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_OpenTASession failed\n");
		return res;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INOUT,
				      TEE_PARAM_TYPE_MEMREF_INOUT);

	/* set test param */
	otp_key_id = g_test_oem_key_id;

	rk_init_flow_test_data(&flow_data, &da, false);

	memset(&tsp_cfg, 0x00, sizeof(tsp_cfg));
	tsp_cfg.tsp_index = 1;
	tsp_cfg.key_group = 1;
	tsp_cfg.is_odd_cw = 1;

	taParams[0].value.a       = otp_key_id;
	taParams[1].memref.size   = sizeof(tsp_cfg);
	taParams[1].memref.buffer = &tsp_cfg;
	taParams[2].memref.size   = sizeof(flow_data);
	taParams[2].memref.buffer = &flow_data;
	taParams[3].memref.size   = sizeof(da);
	taParams[3].memref.buffer = &da;

	res = TEE_InvokeTACommand(sta_session, 0, CRYPTO_SERVICE_CMD_KEYLAD_FLOW_NORMAL,
				  nParamTypes, taParams, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_InvokeTACommand returned 0x%x\n", res);
	}

	if (res || da.len != sizeof(da_data_normal) || memcmp(da_data_normal, da.buff, da.len)) {
		if (res == TEE_ERROR_NOT_SUPPORTED)
			IMSG("CRYPTO_SERVICE_CMD_KEYLAD_FLOW_NORMAL not support.");
		else
			IMSG("compare da FAIL!\n");
	} else {
		IMSG("compare da PASS!\n");
	}

	TEE_CloseTASession(sta_session);

	sta_session = TEE_HANDLE_NULL;
exit:
	IMSG("---------------------------- %s finish --------------------------\n", __func__);

	return res;
}

static TEE_Result rk_keylad_flow_derive_test(void)
{
	TEE_UUID sta_uuid = RK_CRYPTO_SERVICE_UUID;
	TEE_TASessionHandle sta_session = TEE_HANDLE_NULL;
	uint32_t origin;
	TEE_Result res;
	TEE_Param taParams[4];
	uint32_t nParamTypes;
	uint32_t vendor_id = 0;
	keylad_tsp_cfg tsp_cfg;
	keylad_data_t da;
	keylad_flow_data flow_data;

	IMSG("---------------------------- %s start --------------------------\n", __func__);

	if (!rk_is_esck_written(g_test_esck_key_id)) {
		IMSG("Please write ESCK KEY%u first!!!!!!!!!!!\n", g_test_esck_key_id);
		res = TEE_ERROR_BAD_STATE;
		goto exit;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	res = TEE_OpenTASession(&sta_uuid, 0, nParamTypes, taParams, &sta_session, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_OpenTASession failed\n");
		return res;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INOUT,
				      TEE_PARAM_TYPE_MEMREF_INOUT);

	/* set test param */
	vendor_id = 0xbeef;

	rk_init_flow_test_data(&flow_data, &da, true);

	memset(&tsp_cfg, 0x00, sizeof(tsp_cfg));
	tsp_cfg.tsp_index = 0;
	tsp_cfg.key_group = 0;
	tsp_cfg.is_odd_cw = 0;

	taParams[0].value.a       = vendor_id;
	taParams[1].memref.size   = sizeof(tsp_cfg);
	taParams[1].memref.buffer = &tsp_cfg;
	taParams[2].memref.size   = sizeof(flow_data);
	taParams[2].memref.buffer = &flow_data;
	taParams[3].memref.size   = sizeof(da);
	taParams[3].memref.buffer = &da;

	res = TEE_InvokeTACommand(sta_session, 0, CRYPTO_SERVICE_CMD_KEYLAD_FLOW_DERIVE,
				  nParamTypes, taParams, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_InvokeTACommand returned 0x%x\n", res);
	}

	if (res || da.len != sizeof(da_data_derive) || memcmp(da_data_derive, da.buff, da.len)) {
		if (res == TEE_ERROR_NOT_SUPPORTED)
			IMSG("CRYPTO_SERVICE_CMD_KEYLAD_FLOW_DERIVE not support.");
		else
			IMSG("compare da FAIL!\n");
	} else {
		IMSG("compare da PASS!\n");
	}

	TEE_CloseTASession(sta_session);

	sta_session = TEE_HANDLE_NULL;

exit:
	IMSG("---------------------------- %s finish --------------------------\n", __func__);

	return res;
}

TEE_Result handle_keylad_test(void)
{
	rk_keylad_flow_normal_test();
	rk_keylad_flow_derive_test();

	return TEE_SUCCESS;
}

TEE_Result handle_keylad_write(void)
{
	int ret;

	ret = rk_write_esck(g_test_esck_key_id, (uint8_t *)esck_data, sizeof(esck_data));
	if (ret) {
		if (ret == TEE_ERROR_NOT_SUPPORTED)
			IMSG("This platform do not support esck. Skip.");
		else
			goto exit;
	} else {
		IMSG("Write esck successfully.");
	}

	ret = rk_write_oem_otp_key(g_test_oem_key_id, (uint8_t *)otp_key1, sizeof(otp_key1));
	if (ret)
		goto exit;
	else
		IMSG("Write oem otp key 1 successfully.");


exit:
	return ret;
}

static TEE_Result rk_keylad_hmac_test(uint32_t algo, const char *name)
{
	TEE_UUID sta_uuid = RK_CRYPTO_SERVICE_UUID;
	TEE_TASessionHandle sta_session = TEE_HANDLE_NULL;
	uint32_t origin;
	TEE_Result res;
	TEE_Param taParams[4];
	uint32_t nParamTypes;
	uint32_t otp_keyid = g_test_oem_key_id;
	uint32_t key_len = sizeof(otp_key1);
	uint8_t *key = (uint8_t *)otp_key1;
	uint8_t msg[] = {
		0xef, 0x5e, 0xa3, 0xaf, 0x1d, 0x3b, 0x8d, 0x18,
		0xa2, 0x30, 0x68, 0x66, 0x78, 0x68, 0x59, 0x2a,
	};
	uint32_t msg_len = sizeof(msg);
	uint8_t mac_hard[64], mac_soft[64];
	uint32_t mac_hard_len = sizeof(mac_hard);
	uint32_t mac_soft_len = sizeof(mac_soft);

	res = rk_mac_crypto((uint8_t *)msg, mac_soft, msg_len, &mac_soft_len,
			    key, key_len, NULL, algo);
	if (res) {
		EMSG("rk_hmac_soft failed.\n");
		return res;
	}

	//IMSG("--------------TEE_OpenTASession------------\n");
	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE);

	res = TEE_OpenTASession(&sta_uuid, 0, nParamTypes, taParams, &sta_session, &origin);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_OpenTASession failed.\n");
		return res;
	}

	nParamTypes = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_VALUE_INPUT,
				      TEE_PARAM_TYPE_MEMREF_INPUT,
				      TEE_PARAM_TYPE_MEMREF_OUTPUT);

	taParams[0].value.a = algo;

	taParams[1].value.a = otp_keyid;
	taParams[1].value.b = key_len;

	taParams[2].memref.buffer = msg;
	taParams[2].memref.size   = msg_len;

	taParams[3].memref.buffer = mac_hard;
	taParams[3].memref.size   = mac_hard_len;

	res = TEE_InvokeTACommand(sta_session, 0,
				 CRYPTO_SERVICE_CMD_USER_TA_OEM_OTP_KEY_HMAC,
				 nParamTypes, taParams, &origin);
	if (res != TEE_SUCCESS && res != TEE_ERROR_NOT_SUPPORTED) {
		EMSG("TEE_InvokeTACommand returned 0x%x.\n", res);
	}

	mac_hard_len = taParams[3].memref.size;

	TEE_CloseTASession(sta_session);

	sta_session = TEE_HANDLE_NULL;

	if (res)
		goto exit;

	if (mac_hard_len != mac_soft_len ||
		memcmp(mac_hard, mac_soft, mac_hard_len)) {
		EMSG("hmac value mismatch!\n");
		res = TEE_ERROR_MAC_INVALID;
	}

exit:
	if(res == 0)
		IMSG("%-16s using RK_OEM_OTP_KEY%u test success.\n", name, otp_keyid);
	else if (res == TEE_ERROR_NOT_SUPPORTED)
		IMSG("%-16s using RK_OEM_OTP_KEY%u test not support.\n", name, otp_keyid);
	else
		IMSG("%-16s using RK_OEM_OTP_KEY%u test failed.\n", name, otp_keyid);

	return res;
}

TEE_Result handle_keylad_hmac(void)
{
	TEE_Result res = TEE_SUCCESS;

	IMSG("---------------------------- %s start --------------------------\n", __func__);

	if (!rk_is_oem_otp_key_written(g_test_oem_key_id)) {
		IMSG("Please write OEM KEY%u first [ rktest keylad_write ] !!!!!!!!!!!\n",
		     g_test_oem_key_id);
		res = TEE_ERROR_BAD_STATE;
		goto exit;
	}

	rk_keylad_hmac_test(TEE_ALG_HMAC_MD5,    "HMAC_MD5");
	rk_keylad_hmac_test(TEE_ALG_HMAC_SHA1,   "HMAC_SHA1");
	rk_keylad_hmac_test(TEE_ALG_HMAC_SHA256, "HMAC_SHA256");
	rk_keylad_hmac_test(TEE_ALG_HMAC_SHA512, "HMAC_SHA512");
	rk_keylad_hmac_test(TEE_ALG_HMAC_SM3,    "HMAC_SM3");

exit:
	IMSG("---------------------------- %s finish --------------------------\n", __func__);

	return res;
}
