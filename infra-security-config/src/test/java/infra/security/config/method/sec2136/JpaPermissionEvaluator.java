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

package infra.security.config.method.sec2136;

import java.io.Serializable;

import jakarta.persistence.EntityManager;

import infra.beans.factory.annotation.Autowired;
import infra.security.access.PermissionEvaluator;
import infra.security.core.Authentication;

/**
 * @author Rob Winch
 *
 */
public class JpaPermissionEvaluator implements PermissionEvaluator {

	@Autowired
	private EntityManager entityManager;

	public JpaPermissionEvaluator() {
		System.out.println("initializing " + this);
	}

	@Override
	public boolean hasPermission(Authentication authentication, Object targetDomainObject, Object permission) {
		return true;
	}

	@Override
	public boolean hasPermission(Authentication authentication, Serializable targetId, String targetType,
			Object permission) {
		return true;
	}

}
