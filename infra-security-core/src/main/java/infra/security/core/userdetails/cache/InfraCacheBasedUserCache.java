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

package infra.security.core.userdetails.cache;

import org.jspecify.annotations.Nullable;

import infra.cache.Cache;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.userdetails.UserCache;
import infra.security.core.userdetails.UserDetails;

/**
 * Caches {@link UserDetails} instances in a Infra defined {@link Cache}.
 *
 * @author Marten Deinum
 */
public class InfraCacheBasedUserCache implements UserCache {

  private static final Logger logger = LoggerFactory.getLogger(InfraCacheBasedUserCache.class);

  private final Cache cache;

  public InfraCacheBasedUserCache(Cache cache) {
    Assert.notNull(cache, "cache mandatory");
    this.cache = cache;
  }

  @Override
  public @Nullable UserDetails getUserFromCache(String username) {
    Cache.ValueWrapper element = (username != null) ? this.cache.get(username) : null;
    logger.debug("Cache hit: {}; username: {}", element != null, username);
    return element != null ? (UserDetails) element.get() : null;
  }

  @Override
  public void putUserInCache(UserDetails user) {
    logger.debug("Cache put: {}", user.getUsername());
    this.cache.put(user.getUsername(), user);
  }

  public void removeUserFromCache(UserDetails user) {
    logger.debug("Cache remove: {}", user.getUsername());
    this.removeUserFromCache(user.getUsername());
  }

  @Override
  public void removeUserFromCache(String username) {
    this.cache.evict(username);
  }

}
