// useServerInfo.ts — the public /health of the server behind the Session socket; asked again whenever that socket (re)connects,
// so a server restarted with a model key or an identity file is noticed without a page reload.

import { useEffect, useState } from "react";
import { fetchServerInfo, UNKNOWN_SERVER, type ServerInfo } from "../lib/serverInfo";

export function useServerInfo(wsUrl: string, connected: boolean): ServerInfo {
  const [info, setInfo] = useState<ServerInfo>(UNKNOWN_SERVER);
  useEffect(() => {
    let current = true;
    void fetchServerInfo(wsUrl, (u) => fetch(u, { credentials: "omit" })).then((next) => {
      // a failed refresh keeps the last answer: "unknown" would flip the source selector under the user
      if (current && next !== UNKNOWN_SERVER) setInfo(next);
    });
    return () => {
      current = false;
    };
  }, [wsUrl, connected]);
  return info;
}
