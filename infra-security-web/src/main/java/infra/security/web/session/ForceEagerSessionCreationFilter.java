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

import infra.session.Session;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;

/**
 * Eagerly creates {@link Session} if it does not already exist.
 *
 * @author Rob Winch
 */
public class ForceEagerSessionCreationFilter extends GenericFilterBean {

  @Override
  public void doFilter(ServerHttpExchange request, FilterChain filterChain) throws Exception {
    Session session = request.getSession();
    if (this.logger.isDebugEnabled() && session.isNew()) {
      this.logger.debug("Created session eagerly");
    }
    filterChain.doFilter(request);
  }

}
