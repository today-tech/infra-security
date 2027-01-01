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

import infra.web.ServerHttpExchange;

/**
 * Checks the request URI for path segments equal to {@code .} or {@code ..} and
 * rejects encoded slashes by default. The returned {@link FirewalledHttpExchange}
 * also validates redirect locations.
 * <p>
 * Prefer {@link StrictHttpFirewall} for more comprehensive request validation.
 *
 * @author Luke Taylor
 * @see StrictHttpFirewall
 */
public class DefaultHttpFirewall implements HttpFirewall {

  private boolean allowUrlEncodedSlash;

  @Override
  public FirewalledHttpExchange getFirewalledContext(ServerHttpExchange request) throws RequestRejectedException {
    FirewalledHttpExchange firewalledRequest = new FirewalledHttpExchange(request);
    if (!isNormalized(firewalledRequest.getRequestURI())) {
      throw new RequestRejectedException(
              "Un-normalized paths are not supported: " + firewalledRequest.getRequestURI());
    }
    String requestURI = firewalledRequest.getRequestURI();
    if (containsInvalidUrlEncodedSlash(requestURI)) {
      throw new RequestRejectedException("The requestURI cannot contain encoded slash. Got " + requestURI);
    }
    return firewalledRequest;
  }

  /**
   * <p>
   * Sets if the application should allow a URL encoded slash character.
   * </p>
   * <p>
   * If true (default is false), a URL encoded slash will be allowed in the URL.
   * Allowing encoded slashes can cause security vulnerabilities in some situations
   * depending on how the container constructs the ServerHttpExchange.
   * </p>
   *
   * @param allowUrlEncodedSlash the new value (default false)
   */
  public void setAllowUrlEncodedSlash(boolean allowUrlEncodedSlash) {
    this.allowUrlEncodedSlash = allowUrlEncodedSlash;
  }

  private boolean containsInvalidUrlEncodedSlash(String uri) {
    if (this.allowUrlEncodedSlash || uri == null) {
      return false;
    }
    return uri.contains("%2f") || uri.contains("%2F");
  }

  /**
   * Checks whether a path is normalized (doesn't contain path traversal sequences like
   * "./", "/../" or "/.")
   *
   * @param path the path to test
   * @return true if the path doesn't contain any path-traversal character sequences.
   */
  private boolean isNormalized(String path) {
    for (int i = path.length(); i > 0; ) {
      int slashIndex = path.lastIndexOf('/', i - 1);
      int gap = i - slashIndex;
      if (gap == 2 && path.charAt(slashIndex + 1) == '.') {
        // ".", "/./" or "/."
        return false;
      }
      if (gap == 3 && path.charAt(slashIndex + 1) == '.' && path.charAt(slashIndex + 2) == '.') {
        return false;
      }
      i = slashIndex;
    }
    return true;
  }

}
