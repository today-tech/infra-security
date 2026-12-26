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

package infra.security.web.header.writers;

import java.util.ArrayList;
import java.util.List;

import infra.http.HttpStatus;
import infra.security.web.header.Header;
import infra.security.web.header.HeaderWriter;
import infra.web.ServerHttpExchange;

/**
 * Inserts headers to prevent caching if no cache control headers have been specified.
 * Specifically it adds the following headers:
 * <ul>
 * <li>Cache-Control: no-cache, no-store, max-age=0, must-revalidate</li>
 * <li>Pragma: no-cache</li>
 * <li>Expires: 0</li>
 * </ul>
 *
 * @author Rob Winch
 */
public final class CacheControlHeadersWriter implements HeaderWriter {

  private static final String EXPIRES = "Expires";

  private static final String PRAGMA = "Pragma";

  private static final String CACHE_CONTROL = "Cache-Control";

  private final HeaderWriter delegate;

  /**
   * Creates a new instance
   */
  public CacheControlHeadersWriter() {
    this.delegate = new StaticHeadersWriter(createHeaders());
  }

  @Override
  public void writeHeaders(ServerHttpExchange request) {
    if (hasHeader(request, CACHE_CONTROL)
            || hasHeader(request, EXPIRES)
            || hasHeader(request, PRAGMA)
            || request.getStatus() == HttpStatus.NOT_MODIFIED.value()) {
      return;
    }
    this.delegate.writeHeaders(request);
  }

  private boolean hasHeader(ServerHttpExchange response, String headerName) {
    return response.containsResponseHeader(headerName);
  }

  private static List<Header> createHeaders() {
    List<Header> headers = new ArrayList<>(3);
    headers.add(new Header(CACHE_CONTROL, "no-cache, no-store, max-age=0, must-revalidate"));
    headers.add(new Header(PRAGMA, "no-cache"));
    headers.add(new Header(EXPIRES, "0"));
    return headers;
  }

}
