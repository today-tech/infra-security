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

package infra.security.cas.authentication;

import org.jspecify.annotations.Nullable;

import infra.cache.Cache;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;

/**
 * Caches tickets using a Infra MethodIoC defined {@link Cache}.
 *
 * @author Marten Deinum
 */
public class InfraCacheBasedTicketCache implements StatelessTicketCache {

  private static final Logger logger = LoggerFactory.getLogger(InfraCacheBasedTicketCache.class);

  private final Cache cache;

  public InfraCacheBasedTicketCache(Cache cache) {
    Assert.notNull(cache, "cache mandatory");
    this.cache = cache;
  }

  @Override
  public @Nullable CasAuthenticationToken getByTicketId(final String serviceTicket) {
    final Cache.ValueWrapper element = (serviceTicket != null) ? this.cache.get(serviceTicket) : null;
    logger.debug("Cache hit: {}; service ticket: {}", element != null, serviceTicket);
    return (element != null) ? (CasAuthenticationToken) element.get() : null;
  }

  @Override
  public void putTicketInCache(final CasAuthenticationToken token) {
    String key = token.getCredentials().toString();
    logger.debug("Cache put: {}", key);
    this.cache.put(key, token);
  }

  @Override
  public void removeTicketFromCache(final CasAuthenticationToken token) {
    logger.debug("Cache remove: {}", token.getCredentials().toString());
    this.removeTicketFromCache(token.getCredentials().toString());
  }

  @Override
  public void removeTicketFromCache(final String serviceTicket) {
    this.cache.evict(serviceTicket);
  }

}
