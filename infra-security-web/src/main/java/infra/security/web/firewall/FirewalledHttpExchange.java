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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.firewall;

import org.jspecify.annotations.Nullable;

import java.io.IOException;

import infra.web.DelegatingServerHttpExchange;
import infra.web.ServerHttpExchange;

/**
 * Exchange wrapper returned by an {@link HttpFirewall}. Subclasses can restore
 * request values used for security matching in {@link #resetRequest()}.
 *
 * @author Luke Taylor
 */
public class FirewalledHttpExchange extends DelegatingServerHttpExchange {

  private static final String LOCATION_HEADER = "Location";

  /**
   * Constructs a request object wrapping the given request.
   *
   * @throws IllegalArgumentException if the request is null
   */
  public FirewalledHttpExchange(ServerHttpExchange delegate) {
    super(delegate);
  }

  /**
   * Restore any request values changed by the firewall before continuing with the
   * original filter chain. The default implementation leaves the request unchanged.
   * This is separate from {@link ServerHttpExchange#reset()}, which clears the response.
   */
  public void resetRequest() {
  }

  @Override
  public void sendRedirect(String location) throws IOException {
    validateCrlf(LOCATION_HEADER, location);
    super.sendRedirect(location);
  }

  @Override
  public String toString() {
    return "FirewalledRequest[ " + delegate() + "]";
  }

  void validateCrlf(String name, @Nullable String value) {
    if (hasCrlf(name) || hasCrlf(value)) {
      throw new IllegalArgumentException("Invalid characters (CR/LF) in header " + name);
    }
  }

  private boolean hasCrlf(@Nullable String value) {
    return value != null && (value.indexOf('\n') != -1 || value.indexOf('\r') != -1);
  }

}
