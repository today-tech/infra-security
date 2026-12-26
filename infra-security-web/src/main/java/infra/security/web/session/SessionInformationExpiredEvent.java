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

package infra.security.web.session;

import org.jspecify.annotations.Nullable;

import infra.context.ApplicationEvent;
import infra.util.Assert;

import infra.security.core.session.SessionInformation;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * An event for when a {@link SessionInformation} is expired.
 *
 * @author Rob Winch
 */
@SuppressWarnings("serial")
public final class SessionInformationExpiredEvent extends ApplicationEvent {

  private final ServerHttpExchange request;

  private final @Nullable FilterChain filterChain;

  /**
   * Creates a new instance
   *
   * @param sessionInformation the SessionInformation that is expired
   * @param request the ServerHttpExchange
   */
  public SessionInformationExpiredEvent(SessionInformation sessionInformation, ServerHttpExchange request) {
    this(sessionInformation, request, null);
  }

  /**
   * Creates a new instance
   *
   * @param sessionInformation the SessionInformation that is expired
   * @param request the ServerHttpExchange
   * @param filterChain the FilterChain
   */
  public SessionInformationExpiredEvent(SessionInformation sessionInformation, ServerHttpExchange request, @Nullable FilterChain filterChain) {
    super(sessionInformation);
    Assert.notNull(request, "request is required");
    this.request = request;
    this.filterChain = filterChain;
  }

  /**
   * @return the request
   */
  public ServerHttpExchange getRequest() {
    return this.request;
  }

  public SessionInformation getSessionInformation() {
    return (SessionInformation) getSource();
  }

  /**
   * @return the filter chain. Can be {@code null}.
   */
  public @Nullable FilterChain getFilterChain() {
    return this.filterChain;
  }

}
