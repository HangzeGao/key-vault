#ifndef TC_SECURITY_EXAMPLE_TESTS_H
#define TC_SECURITY_EXAMPLE_TESTS_H

#include "tc_security.h"
#include <stdbool.h>

/* 两种联试运行同一组用例。expect_promotion 对应所链接 Next 规则的预期结果。 */
int tcsec_test_exception_cases(bool expect_promotion);

/* 由统一入口提供测试平台的输出。 */
void tcsec_test_demo_line(const char *message);
void tcsec_test_demo_failure(const char *stage, tcsec_status_t rc);

#endif
