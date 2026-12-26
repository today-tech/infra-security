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

package infra.security.web.firewall;

import org.jspecify.annotations.Nullable;

import java.io.IOException;

import infra.web.DelegatingServerHttpExchange;
import infra.web.ServerHttpExchange;

/**
 * Request wrapper which is returned by the {@code HttpFirewall} interface.
 * <p>
 * The only difference is the {@code reset} method which allows some or all of the state
 * to be reset by the {@code FilterChainProxy} when the request leaves the security filter
 * chain.
 *
 * @author Luke Taylor
 */
public class FirewalledHttpContext extends DelegatingServerHttpExchange {

  private static final String LOCATION_HEADER = "Location";

  /**
   * Constructs a request object wrapping the given request.
   *
   * @throws IllegalArgumentException if the request is null
   */
  public FirewalledHttpContext(ServerHttpExchange delegate) {
    super(delegate);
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
