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

package infra.security.access.expression;

import org.jspecify.annotations.Nullable;

import java.io.Serializable;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.PermissionEvaluator;
import infra.security.core.Authentication;

/**
 * A null PermissionEvaluator which denies all access. Used by default for situations when
 * permission evaluation should not be required.
 *
 * @author Luke Taylor
 */
public class DenyAllPermissionEvaluator implements PermissionEvaluator {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  /**
   * @return false always
   */
  @Override
  public boolean hasPermission(Authentication authentication, @Nullable Object target, Object permission) {
    this.logger.warn("Denying user {} permission '{}' on object {}", authentication.getName(),
            permission, target);
    return false;
  }

  /**
   * @return false always
   */
  @Override
  public boolean hasPermission(Authentication authentication, Serializable targetId, String targetType,
          Object permission) {
    this.logger.warn("Denying user {} permission '{}' on object with Id {}", authentication.getName(), permission, targetId);
    return false;
  }

}
