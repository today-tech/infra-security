/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.web.util;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;

/**
 * Internal class for building redirect URLs.
 * <p>
 * Could probably make more use of the classes in java.net for this.
 *
 * @author Luke Taylor
 */
public class RedirectUrlBuilder {

  private @Nullable String scheme;

  private @Nullable String serverName;

  private int port;

  private @Nullable String query;

  private @Nullable String path;

  public void setScheme(String scheme) {
    Assert.isTrue("http".equals(scheme) || "https".equals(scheme), () -> "Unsupported scheme '" + scheme + "'");
    this.scheme = scheme;
  }

  public void setServerName(String serverName) {
    this.serverName = serverName;
  }

  public void setPort(int port) {
    this.port = port;
  }

  public void setQuery(String query) {
    this.query = query;
  }

  public void setPath(String path) {
    this.path = path;
  }

  public String getUrl() {
    StringBuilder sb = new StringBuilder();
    Assert.notNull(this.scheme, "scheme is required");
    Assert.notNull(this.serverName, "serverName is required");
    sb.append(this.scheme).append("://").append(this.serverName);
    // Append the port number if it's not standard for the scheme
    if (this.port != ("http".equals(this.scheme) ? 80 : 443)) {
      sb.append(":").append(this.port);
    }
    if (this.path != null) {
      sb.append(this.path);
    }
    if (this.query != null) {
      sb.append("?").append(this.query);
    }
    return sb.toString();
  }

}
