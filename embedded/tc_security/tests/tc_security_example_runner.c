/*
 * 为生产示例的异常用例提供主机和板卡调试入口。主机通过 main() 执行，
 * 板卡通过 tc_security_demo() 执行。两者分别输出到控制台和调试串口。
 */
#include "tc_security_example_tests.h"

#if !defined(TCSEC_ENABLE_TESTS)
#error "The example test runner requires TCSEC_ENABLE_TESTS"
#endif
#if TCSEC_INTERFACE_VERSION != 1u
#error "This example requires tc_security interface v1"
#endif
#if defined(__BM3883Y__) && !defined(DEBUG)
#error "Board test demos require DEBUG"
#endif
#if defined(TCSEC_DEMO_EXPECT_PROMOTION) && (defined(__BM3883Y__) || defined(__sparc__))
#error "The demo promotion policy is for host tests only"
#endif

#ifdef __BM3883Y__
#include "BSPDebug.h"
#else
#include <stdio.h>
#endif

/* 板卡通过调试串口输出，主机写标准输出。两者使用相同的 PASS 标识。 */
void tcsec_test_demo_line(const char *message)
{
#ifdef __BM3883Y__
    print2("%s\r\n", message);
#else
    puts(message);
#endif
}

/* 失败诊断交给调试串口或标准错误。TCSEC_OK 此处表示断言失败。 */
void tcsec_test_demo_failure(const char *stage, tcsec_status_t rc)
{
#ifdef __BM3883Y__
    if (rc == TCSEC_OK) print2("TC_SECURITY_DEMO FAIL %s mismatch\r\n", stage);
    else print2("TC_SECURITY_DEMO FAIL %s status=%d\r\n", stage, (int)rc);
#else
    if (rc == TCSEC_OK) fprintf(stderr, "TC_SECURITY_DEMO FAIL %s mismatch\n", stage);
    else fprintf(stderr, "TC_SECURITY_DEMO FAIL %s status=%d\n", stage, (int)rc);
#endif
}

/* 板卡调试和仿真共用该入口，测试失败码直接交给调用方。 */
int tc_security_demo(void)
{
#ifdef TCSEC_DEMO_EXPECT_PROMOTION
    /* 与主机专用的放行规则配对，检查 Next 提升。 */
    const int status = tcsec_test_exception_cases(true);
#else
    /* 默认联试规则拒绝 Next，检查 Current 和 Pending 是否保留。 */
    const int status = tcsec_test_exception_cases(false);
#endif
    if (status == 0)
        tcsec_test_demo_line("TC_SECURITY_DEMO PASS");
    return status;
}

#ifndef __BM3883Y__
/* 主机命令以测试返回值作为进程退出码。 */
int main(void)
{
    return tc_security_demo();
}
#endif
