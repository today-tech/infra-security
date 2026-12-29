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

package infra.gradle.convention;

import infra.gradle.TestKit;
import org.gradle.testkit.runner.BuildResult;
import org.gradle.testkit.runner.TaskOutcome;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

public class ShowcaseITest {
	private TestKit testKit;

	@BeforeEach
	void setup(@TempDir Path tempDir) {
		this.testKit = new TestKit(tempDir.toFile());
	}

    @Test
	public void build() throws Exception {
        BuildResult result = this.testKit.withProjectResource("samples/showcase/")
				.withArguments("build", "--stacktrace")
				.forwardOutput()
				.build();
		assertThat(result.getOutput()).contains("BUILD SUCCESSFUL");
	}

	@Test
	public void generatesInfraPom() throws Exception {
		String task = ":bom:generatePomFileForMavenJavaPublication";
		BuildResult result = this.testKit.withProjectResource("samples/showcase/").withArguments(task).build();
		assertThat(result.task(task).getOutcome()).isEqualTo(TaskOutcome.SUCCESS);
		Path pom = this.testKit.getRootDir().toPath().resolve("bom/build/publications/mavenJava/pom-default.xml");
		assertThat(Files.readString(pom)).contains("<name>INFRA Tech</name>",
				"<name>INFRA Security contributors</name>",
				"<connection>scm:git:https://github.com/today-tech/infra-security.git</connection>",
				"<url>https://github.com/today-tech/infra-security/issues</url>");
	}

}
