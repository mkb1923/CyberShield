import { initialize } from "./i18n";
initialize().then(() => import("./main"));
