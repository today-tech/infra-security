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

import infra.util.Assert;
import infra.security.web.header.HeaderWriter;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

/**
 * Delegates to the provided {@link HeaderWriter} when
 * {@link RequestMatcher#matches(ServerHttpExchange)} returns true.
 *
 * @author Rob Winch
 */
public final class DelegatingRequestMatcherHeaderWriter implements HeaderWriter {

  private final RequestMatcher requestMatcher;

  private final HeaderWriter delegateHeaderWriter;

  /**
   * Creates a new instance
   *
   * @param requestMatcher the {@link RequestMatcher} to use. If returns true, the
   * delegateHeaderWriter will be invoked.
   * @param delegateHeaderWriter the {@link HeaderWriter} to invoke if the
   * {@link RequestMatcher} returns true.
   */
  public DelegatingRequestMatcherHeaderWriter(RequestMatcher requestMatcher, HeaderWriter delegateHeaderWriter) {
    Assert.notNull(requestMatcher, "requestMatcher is required");
    Assert.notNull(delegateHeaderWriter, "delegateHeaderWriter is required");
    this.requestMatcher = requestMatcher;
    this.delegateHeaderWriter = delegateHeaderWriter;
  }

  @Override
  public void writeHeaders(ServerHttpExchange request) {
    if (this.requestMatcher.matches(request)) {
      this.delegateHeaderWriter.writeHeaders(request);
    }
  }

  @Override
  public String toString() {
    return "%s [requestMatcher=%s, delegateHeaderWriter=%s]".formatted(getClass().getName(), this.requestMatcher, this.delegateHeaderWriter);
  }

}
