"""运行一次证书任务并将结果作为进程退出码返回。"""

import logging
import re
import sys
from contextlib import closing
from datetime import UTC, datetime

import requests

from teocertmanager.database import Database, connect
from teocertmanager.job import CertificateJob, error_details
from teocertmanager.tencent import TencentCloud
from teocertmanager.zerossl import ZeroSSL

LOG = logging.getLogger("teocertmanager")


class SingleLineFormatter(logging.Formatter):
    """使用容器本地时间，保证一条日志只输出一行。"""

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        """从日志记录产生的时刻计算容器时区的实际偏移。"""
        return (
            datetime.fromtimestamp(record.created, UTC)
            .astimezone()
            .isoformat(timespec="seconds")
        )

    def format(self, record: logging.LogRecord) -> str:
        """转义消息中常见的换行符。"""
        return re.sub(
            r"\r\n|[\r\n\v\f\x1c-\x1e\x85\u2028\u2029]",
            lambda _: r"\n",
            super().format(record),
        )


def main() -> int:
    """初始化日志和客户端，在当前进程完成后关闭连接。"""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(SingleLineFormatter("%(asctime)s %(levelname)s %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    LOG.info("证书管理任务开始")
    stage = "连接数据库"
    exit_code = 1
    try:
        with closing(connect()) as connection:
            LOG.info("数据库已连接")
            stage = "获取数据库会话锁"
            database = Database(connection)
            if database.acquire_lock():
                LOG.info("已获取数据库会话锁")
                stage = "读取任务配置"
                settings = database.settings()
                LOG.info("已读取数据库中的任务配置")
                stage = "执行证书管理任务"
                with requests.Session() as session:
                    job = CertificateJob(
                        database,
                        settings,
                        ZeroSSL(settings, session),
                        TencentCloud(settings),
                    )
                    exit_code = job.run()
            else:
                LOG.info("已有任务持有数据库会话锁，本次退出")
                exit_code = 0
    except Exception as exc:
        exit_code = 1
        LOG.error("证书管理任务失败 %s", error_details(exc, stage))
    LOG.info("证书管理任务结束 exit_code=%d", exit_code)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
