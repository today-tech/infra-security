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

package infra.security.config.test;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

import infra.security.test.context.TestSecurityContextHolder;

public class InfraTestContextExtension implements BeforeEachCallback, AfterEachCallback {

	@Override
	public void afterEach(ExtensionContext context) throws Exception {
		TestSecurityContextHolder.clearContext();
		getContexts(context.getRequiredTestInstance()).forEach(InfraTestContext::close);
	}

	@Override
	public void beforeEach(ExtensionContext context) throws Exception {
		Object testInstance = context.getRequiredTestInstance();
		getContexts(testInstance).forEach((springTestContext) -> springTestContext.setTest(testInstance));
	}

	private static List<InfraTestContext> getContexts(Object test) throws IllegalAccessException {
		Field[] declaredFields = test.getClass().getDeclaredFields();
		List<InfraTestContext> result = new ArrayList<>();
		for (Field field : declaredFields) {
			if (InfraTestContext.class.isAssignableFrom(field.getType())) {
				result.add((InfraTestContext) field.get(test));
			}
		}
		return result;
	}

}
