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

package infra.security.web.authentication;

import org.jspecify.annotations.Nullable;

import java.io.Serial;
import java.io.Serializable;
import java.util.Objects;

import infra.web.ServerHttpExchange;

/**
 * A holder of selected HTTP details related to a web authentication request.
 *
 * @author Ben Alex
 * @author Luke Taylor
 */
public class WebAuthenticationDetails implements Serializable {

  @Serial
  private static final long serialVersionUID = 1L;

  private final String remoteAddress;

  private final @Nullable String sessionId;

  /**
   * Records the remote address and will also set the session Id if a session already
   * exists (it won't create one).
   *
   * @param request that the authentication request was received from
   */
  public WebAuthenticationDetails(ServerHttpExchange request) {
    this(request.getRemoteIp(), request.getSessionId());
  }

  /**
   * Constructor to add Jackson serialize/deserialize support
   *
   * @param remoteAddress remote address of current request
   * @param sessionId session id
   */
  public WebAuthenticationDetails(String remoteAddress, @Nullable String sessionId) {
    this.remoteAddress = remoteAddress;
    this.sessionId = sessionId;
  }

  /**
   * Indicates the TCP/IP address the authentication request was received from.
   *
   * @return the address
   */
  public String getRemoteAddress() {
    return this.remoteAddress;
  }

  /**
   * Indicates the <code>Session</code> id the authentication request was received
   * from.
   *
   * @return the session ID
   */
  public @Nullable String getSessionId() {
    return this.sessionId;
  }

  @Override
  public boolean equals(@Nullable Object o) {
    if (this == o) {
      return true;
    }
    if (o == null || getClass() != o.getClass()) {
      return false;
    }
    WebAuthenticationDetails that = (WebAuthenticationDetails) o;
    return Objects.equals(this.remoteAddress, that.remoteAddress) && Objects.equals(this.sessionId, that.sessionId);
  }

  @Override
  public int hashCode() {
    return Objects.hash(this.remoteAddress, this.sessionId);
  }

  @Override
  public String toString() {
    return "%s [RemoteIpAddress=%s, SessionId=%s]".formatted(getClass().getSimpleName(), this.getRemoteAddress(), this.getSessionId());
  }

}
