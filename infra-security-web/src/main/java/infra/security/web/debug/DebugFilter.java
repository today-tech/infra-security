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

package infra.security.web.debug;

import org.jspecify.annotations.Nullable;

import java.util.Collection;
import java.util.Iterator;
import java.util.List;

import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * INFRA Security debugging filter.
 * <p>
 * Logs information (such as session creation) to help the user understand how requests
 * are being handled by INFRA Security and provide them with other relevant information
 * (such as when sessions are being created).
 *
 * @author Luke Taylor
 * @author Rob Winch
 */
public final class DebugFilter implements Filter {

  static final String ALREADY_FILTERED_ATTR_NAME = DebugFilter.class.getName().concat(".FILTERED");

  private final FilterChainProxy filterChainProxy;

  private final Logger logger = new Logger();

  public DebugFilter(FilterChainProxy filterChainProxy) {
    this.filterChainProxy = filterChainProxy;
  }

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain chain) throws Exception {
    List<Filter> filters = getFilters(request);
    this.logger.info("Request received for %s headers: \n%s\n\n%s".formatted(request, formatHeaders(request), formatFilters(filters)));
    if (request.getAttribute(ALREADY_FILTERED_ATTR_NAME) == null) {
      invokeWithWrappedRequest(request, chain);
    }
    else {
      this.filterChainProxy.doFilter(request, chain);
    }
  }

  private void invokeWithWrappedRequest(ServerHttpExchange request, FilterChain filterChain) throws Exception {
    request.setAttribute(ALREADY_FILTERED_ATTR_NAME, Boolean.TRUE);
    try {
      this.filterChainProxy.doFilter(request, filterChain);
    }
    finally {
      request.removeAttribute(ALREADY_FILTERED_ATTR_NAME);
    }
  }

  String formatHeaders(ServerHttpExchange request) {
    StringBuilder sb = new StringBuilder();
    Collection<String> eHeaderNames = request.getHeaderNames();
    for (String headerName : eHeaderNames) {
      sb.append(headerName);
      sb.append(": ");
      Iterator<String> eHeaderValues = request.getHeaders(headerName).iterator();
      while (eHeaderValues.hasNext()) {
        sb.append(eHeaderValues.next());
        if (eHeaderValues.hasNext()) {
          sb.append(", ");
        }
      }
      sb.append("\n");
    }
    return sb.toString();
  }

  String formatFilters(@Nullable List<Filter> filters) {
    StringBuilder sb = new StringBuilder();
    sb.append("Security filter chain: ");
    if (filters == null) {
      sb.append("no match");
    }
    else if (filters.isEmpty()) {
      sb.append("[] empty (bypassed by security='none') ");
    }
    else {
      sb.append("[\n");
      for (Filter f : filters) {
        sb.append("  ").append(f.getClass().getSimpleName()).append("\n");
      }
      sb.append("]");
    }

    return sb.toString();
  }

  private @Nullable List<Filter> getFilters(ServerHttpExchange request) {
    for (SecurityFilterChain chain : this.filterChainProxy.getFilterChains()) {
      if (chain.matches(request)) {
        return chain.getFilters();
      }
    }

    return null;
  }

  public FilterChainProxy getFilterChainProxy() {
    return this.filterChainProxy;
  }

}
