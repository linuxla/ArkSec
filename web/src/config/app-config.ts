import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "方舟安全 ArkSec",
  version: packageJson.version,
  copyright: `© ${currentYear}, 方舟安全 ArkSec.`,
  meta: {
    title: "ArkSec 双擎·渗透与代码审计平台",
    description: "LLM 驱动的自主渗透测试系统控制台",
  },
};
